require "../support/minitest_helper"

# Harness for the suspension spec below: enter raw mode on the tty given as
# the argument, announce readiness and the process id on it, then idle until
# signalled. Checked before anything else runs, because the spec binary would
# otherwise run its tests here.
if ARGV[0]? == "--tstp-harness"
  slave = File.open(ARGV[1]? || raise("the harness needs a tty path"), "r+")
  AgeSh::Client::Terminal.raw(fd: slave.fd) do
    slave.puts "ready #{Process.pid}"
    slave.flush
    loop { sleep 50.milliseconds }
  end
end

# CL-8: an external `kill -TSTP` must not leave the user's terminal raw while
# the client is suspended. The child harness is a real process on a real pty,
# so the states below are read from the kernel, not from a stub.
describe "AgeSh::Client::Terminal across an external SIGTSTP" do
  HARNESS_ARG = "--tstp-harness"
  NEWLINE     = '\n'.ord.to_u8

  private def raw_active?(fd : Int32) : Bool
    termios = LibC::Termios.new
    assert_equal 0, LibC.tcgetattr(fd, pointerof(termios))
    !termios.c_lflag.bits_set?(LibC::ICANON)
  end

  private def wait_until(deadline : Time::Instant, &) : Bool
    while Time.instant < deadline
      return true if yield
      sleep 20.milliseconds
    end
    false
  end

  {% if flag?(:linux) %}
    # The state field of /proc/<pid>/stat, after the command name, which may
    # hold spaces and parentheses, so the split is at the last ')'.
    private def child_stopped?(pid : Int32) : Bool
      stat = File.read("/proc/#{pid}/stat") rescue return false
      stat.rpartition(')')[2].lstrip[0]? == 'T'
    end
  {% end %}

  it "hands the terminal back while suspended and re-enters raw on SIGCONT" do
    master_fd, slave_path = AgeSh::PTY.allocate
    master = IO::FileDescriptor.new(master_fd)
    slave = File.open(slave_path, "r+")
    pid = 0
    begin
      exe = Process.executable_path || raise "no executable path"
      spawn do
        Process.run(exe, [HARNESS_ARG, slave_path])
      end

      # The harness announces itself on the tty once it is in raw mode.
      master.read_timeout = 100.milliseconds
      ready = Time.instant + 10.seconds
      line = IO::Memory.new
      while Time.instant < ready
        begin
          byte = master.read_byte
        rescue IO::TimeoutError
          next
        end
        break if byte.nil?
        break if byte == NEWLINE
        line.write_byte(byte)
      end
      ready_line = String.new(line.to_slice)
      raise "the harness never announced readiness: #{ready_line.inspect}" unless ready_line.starts_with?("ready ")
      pid = ready_line.lchop("ready ").to_i

      assert raw_active?(slave.fd), "the harness did not enter raw mode"

      # Suspend: the terminal must be cooked again before the shell inherits
      # it, and the child must actually be stopped.
      LibC.kill(pid, Signal::TSTP.value)
      assert wait_until(Time.instant + 5.seconds) { !raw_active?(slave.fd) },
        "the terminal stayed raw after SIGTSTP"
      {% if flag?(:linux) %}
        assert wait_until(Time.instant + 5.seconds) { child_stopped?(pid) },
          "the child was not stopped by SIGTSTP"
      {% end %}

      # Continue: raw mode must come back before the session does.
      LibC.kill(pid, Signal::CONT.value)
      assert wait_until(Time.instant + 5.seconds) { raw_active?(slave.fd) },
        "the terminal did not return to raw mode after SIGCONT"
    ensure
      LibC.kill(pid, LibC::SIGKILL) if pid > 0
      slave.close rescue nil
      master.close rescue nil
    end
  end
end

# The ensure of `raw` clears the suspend state under STATE_LOCK before it
# restores the terminal and resets the traps, so a SIGCONT trap fiber that
# lands in the window between the session ending and the traps being reset
# finds the state already cleared and cannot flip the tty back to raw. The
# hooks below run the trap bodies the same way their fibers would.
describe "AgeSh::Client::Terminal a late SIGCONT after the session ended" do
  private def with_pty_fd(&)
    master_fd, slave_path = AgeSh::PTY.allocate
    slave = File.open(slave_path, "r+")
    begin
      yield slave.fd
    ensure
      slave.close rescue nil
      IO::FileDescriptor.new(master_fd).close rescue nil
    end
  end

  private def raw_active?(fd : Int32) : Bool
    termios = LibC::Termios.new
    assert_equal 0, LibC.tcgetattr(fd, pointerof(termios))
    !termios.c_lflag.bits_set?(LibC::ICANON)
  end

  it "re-enters raw mode on SIGCONT while the session is still running" do
    with_pty_fd do |slave_fd|
      AgeSh::Client::Terminal.raw(fd: slave_fd) do
        # The SIGTSTP trap handed the tty back and marked the session
        # suspended; `fg` delivers SIGCONT, which puts raw back.
        assert AgeSh::Client::Terminal.simulate_suspend,
          "the suspend trap did not report a live session"
        refute raw_active?(slave_fd), "the suspend trap left the terminal raw"

        AgeSh::Client::Terminal.late_sigcont
        assert raw_active?(slave_fd), "SIGCONT did not re-enter raw mode"
      end
    end
  end

  it "leaves the terminal cooked when the trap runs after raw mode exited" do
    with_pty_fd do |slave_fd|
      ran_in_window = false
      hook = -> {
        AgeSh::Client::Terminal.late_sigcont
        ran_in_window = true
        nil
      }
      AgeSh::Client::Terminal.hook_ensure(hook) do
        AgeSh::Client::Terminal.raw(fd: slave_fd) do
          AgeSh::Client::Terminal.simulate_suspend
        end
      end

      assert ran_in_window, "the hook never ran in the ensure window"
      refute raw_active?(slave_fd),
        "the late SIGCONT flipped the terminal back to raw after the session ended"
    end
  end
end

# The SIGTSTP trap's restore-plus-mark happens under one STATE_LOCK section,
# and every trap fiber checks the session-active flag there. The two
# orderings that could stop a finished process or leave the tty raw — a trap
# dispatched before the session ended whose fiber only runs after it, and a
# fresh SIGTSTP arriving between the ensure's clear and the trap reset — are
# driven here deterministically, in the ensure window where either can still
# run, well before any multithreaded runtime could make the interleaving real.
describe "AgeSh::Client::Terminal a SIGTSTP trap around the session end" do
  private def with_pty_fd(&)
    master_fd, slave_path = AgeSh::PTY.allocate
    slave = File.open(slave_path, "r+")
    begin
      yield slave.fd
    ensure
      slave.close rescue nil
      IO::FileDescriptor.new(master_fd).close rescue nil
    end
  end

  private def raw_active?(fd : Int32) : Bool
    termios = LibC::Termios.new
    assert_equal 0, LibC.tcgetattr(fd, pointerof(termios))
    !termios.c_lflag.bits_set?(LibC::ICANON)
  end

  it "makes a trap dispatched before the end but running after it a no-op" do
    with_pty_fd do |slave_fd|
      stale_stopped = false
      ran_in_window = false
      hook = -> {
        # The SIGTSTP trap was dispatched while the session was live, but its
        # fiber only runs now — after the ensure cleared the state and
        # restored the tty, before the traps are reset.
        stale_stopped = AgeSh::Client::Terminal.simulate_suspend
        # The SIGCONT `fg` would deliver, against an armed or already
        # dispatched handler, which is where the raw re-entry used to land.
        AgeSh::Client::Terminal.late_sigcont
        ran_in_window = true
        nil
      }
      AgeSh::Client::Terminal.hook_ensure(hook) do
        AgeSh::Client::Terminal.raw(fd: slave_fd) { }
      end

      assert ran_in_window, "the hook never ran in the ensure window"
      refute stale_stopped,
        "a stale SIGTSTP trap asked to stop a process whose session had ended"
      refute raw_active?(slave_fd),
        "the stale SIGTSTP trap and the SIGCONT left the terminal raw"
    end
  end

  it "ignores a fresh SIGTSTP after the ensure's clear but before the reset" do
    with_pty_fd do |slave_fd|
      fresh_stopped = false
      ran_in_window = false
      hook = -> {
        # A second SIGTSTP lands in the window between the ensure's clear and
        # the trap reset: the handler is still armed, the session is over.
        fresh_stopped = AgeSh::Client::Terminal.simulate_suspend
        ran_in_window = true
        nil
      }
      AgeSh::Client::Terminal.hook_ensure(hook) do
        AgeSh::Client::Terminal.raw(fd: slave_fd) { }
      end

      assert ran_in_window, "the hook never ran in the ensure window"
      refute fresh_stopped,
        "a fresh SIGTSTP asked to stop the process after the session ended"

      # The SIGCONT the shell would deliver on `fg`, handler still armed.
      AgeSh::Client::Terminal.late_sigcont
      refute raw_active?(slave_fd),
        "the SIGCONT after the fresh SIGTSTP flipped the terminal back to raw"
    end
  end
end

# The suspend traps must exist only for the duration of raw mode: trapped
# while active, reset on exit so no handler is left behind for the shell or a
# later session to trip over.
describe "AgeSh::Client::Terminal suspend traps lifecycle" do
  private def with_pty_fd(&)
    master_fd, slave_path = AgeSh::PTY.allocate
    slave = File.open(slave_path, "r+")
    begin
      yield slave.fd
    ensure
      slave.close rescue nil
      IO::FileDescriptor.new(master_fd).close rescue nil
    end
  end

  private def suspend_trapped? : Bool
    !!Signal::TSTP.trap_handler? && !!Signal::CONT.trap_handler?
  end

  it "traps TSTP and CONT only while raw mode is active" do
    with_pty_fd do |slave_fd|
      refute suspend_trapped?, "the traps were installed before raw mode"

      AgeSh::Client::Terminal.raw(fd: slave_fd) do
        assert suspend_trapped?, "the traps were not installed inside raw mode"
      end

      refute suspend_trapped?, "a trap was left behind after raw mode exited"
    end
  end

  it "resets the traps when entering raw mode fails" do
    # A pipe is not a terminal, so tcgetattr fails and `raw` must bail out
    # without leaving the suspend traps installed.
    read_end, write_end = IO.pipe
    begin
      assert_raises(AgeSh::Error) do
        AgeSh::Client::Terminal.raw(fd: read_end.fd) { raise "must not yield" }
      end
      refute suspend_trapped?, "the traps survived a failed raw-mode switch"
    ensure
      read_end.close rescue nil
      write_end.close rescue nil
    end
  end
end
