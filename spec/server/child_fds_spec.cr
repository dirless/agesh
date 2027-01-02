require "../support/minitest_helper"

# A forked session child must inherit nothing but its own stdin, stdout and
# stderr. An fd left over from the server is a channel into whatever that fd
# was opened for, which is how one user's session can reach another's.
# Reading the child's own /proc is what makes the answer visible, so this is
# Linux only.
{% if flag?(:linux) %}
  describe AgeSh::ChildFds do
    # The parent's extra descriptors: a pty master and a pipe. Neither is
    # close-on-exec, so only ChildFds.close_inherited can keep them out of the
    # child. Both are closed when the block returns.
    private def with_extra_fds(&)
      master_fd, _slave_path = AgeSh::PTY.allocate
      pipe_fds = uninitialized LibC::Int[2]
      if LibC.pipe2(pipe_fds, 0) < 0
        LibC.close(master_fd)
        raise "pipe2 failed: #{Errno.value}"
      end

      begin
        yield master_fd, pipe_fds[0]
      ensure
        LibC.close(master_fd) rescue nil
        LibC.close(pipe_fds[0]) rescue nil
        LibC.close(pipe_fds[1]) rescue nil
      end
    end

    # Closes 0-2 and runs the block with those numbers free, then puts the
    # original streams back: what a daemon looks like from the inside when a
    # script started it with the standard streams closed (issue #158). The
    # originals are duplicated above fd 2 first, so the suite's own output
    # survives the window.
    private def with_stdio_closed(&)
      saved = uninitialized LibC::Int[3]
      (0..2).each do |target|
        fd = LibC.dup(target)
        if fd < 0
          (0...target).each { |t| LibC.close(saved[t]) }
          raise "dup of fd #{target} failed: #{Errno.value}"
        end
        saved[target] = fd
      end

      begin
        (0..2).each { |target| LibC.close(target) }
        yield
      ensure
        # Whatever the block left on 0-2 — a spawn that failed part-way can
        # have handed a pipe one of those numbers — goes, and the originals
        # are duplicated back onto their numbers.
        (0..2).each do |target|
          LibC.close(target) if LibC.fcntl(target, LibC::F_GETFD) >= 0
        end
        (0..2).each do |target|
          LibC.dup2(saved[target], target)
          LibC.close(saved[target])
        end
      end
    end

    # The user the exec child runs as, taken from passwd rather than invented so
    # that the home directory it chdirs into exists.
    private def spec_user : AgeSh::UserInfo
      username = ENV["USER"]? || "root"
      AgeSh::UserInfo.lookup(username) || raise "no passwd entry for #{username}"
    end

    # Runs `argv` to completion and returns {stdout, stderr, exit code}. A read
    # that never ends fails the example instead of hanging the suite.
    private def run_child(argv : Array(String), &) : {String, String, Int32}
      result = AgeSh::ExecSession.spawn_with_pipes(argv, spec_user)
      stdin_io = IO::FileDescriptor.new(result.stdin_fd)
      stdout_io = IO::FileDescriptor.new(result.stdout_fd)
      stderr_io = IO::FileDescriptor.new(result.stderr_fd)
      begin
        yield stdin_io
        stdout_io.read_timeout = 10.seconds
        stderr_io.read_timeout = 10.seconds
        stdout = stdout_io.gets_to_end
        stderr = stderr_io.gets_to_end
        status = AgeSh::UserSession.wait(result.child_pid)
        {stdout, stderr, AgeSh::UserSession.exit_code(status)}
      ensure
        stdin_io.close rescue nil
        stdout_io.close rescue nil
        stderr_io.close rescue nil
      end
    end

    it "gives the forked command nothing but fds 0, 1 and 2" do
      with_extra_fds do |master_fd, pipe_fd|
        # Both must really be open when the fork happens, or the child's answer
        # would be right for the wrong reason.
        assert File.exists?("/proc/self/fd/#{master_fd}")
        assert File.exists?("/proc/self/fd/#{pipe_fd}")

        # The glob is expanded by the shell itself: `ls` would open the directory
        # it lists and add an fd of its own.
        stdout, stderr, code = run_child(["/bin/sh", "-c", "echo /proc/self/fd/*"]) { }
        names = stdout.split

        assert_equal 0, code, "the child failed: #{stderr.inspect}"
        assert_equal %w[/proc/self/fd/0 /proc/self/fd/1 /proc/self/fd/2], names.first(3)
        # The glob needs a directory fd too, taken from the lowest free number, so
        # a child that inherited nothing but 0-2 reports exactly one more entry.
        # A leaked descriptor would show up here, above or below it.
        assert_equal ["/proc/self/fd/3"], names[3..]
      end
    end

    # As a server started with nohup, or with & in a script, would pass on.
    it "gives the command no ignored or blocked signal" do
      ignored = [Signal::HUP, Signal::INT, Signal::QUIT]
      blocked = uninitialized LibC::SigsetT
      previous = uninitialized LibC::SigsetT
      LibC.sigemptyset(pointerof(blocked))
      LibC.sigaddset(pointerof(blocked), LibC::SIGUSR2)
      ignored.each(&.ignore)
      LibC.pthread_sigmask(LibC::SIG_SETMASK, pointerof(blocked), pointerof(previous))
      begin
        stdout, _stderr, code = run_child(["/bin/cat", "/proc/self/status"]) { }
        assert_equal 0, code
        masks = stdout.lines.select(&.matches?(/\ASig(Ign|Blk):/)).map(&.split.last)
        assert_equal ["0000000000000000"] * 2, masks
      ensure
        LibC.pthread_sigmask(LibC::SIG_SETMASK, pointerof(previous), Pointer(LibC::SigsetT).null)
        ignored.each(&.reset)
      end
    end

    it "keeps the session's own pipes usable after the spawn" do
      marker = "agesh-child-fds-#{Random.rand(1_000_000)}"
      # Closing stdin is how the session tells the child its input is done, so
      # the pipe the parent holds has to stay writable and closable.
      stdout, stderr, code = run_child(["/bin/sh", "-c", "read line; echo \"got:$line\""]) do |stdin|
        stdin.write("#{marker}\n".to_slice)
        stdin.close
      end

      assert_equal 0, code, "the child failed: #{stderr.inspect}"
      assert_equal "got:#{marker}\n", stdout
      assert_equal "", stderr
    end

    # The following examples stand in for a daemon started with 0-2 closed:
    # the pipes and the PTY slave it opens for a session child would then
    # land on those numbers, and the child's dup2 of a descriptor onto itself
    # is a no-op that keeps FD_CLOEXEC, closing the stream at execve.
    it "leaves a descriptor at or above fd 3 where it is" do
      fd = LibC.open("/dev/null", LibC::O_RDONLY)
      assert fd > 2
      assert_equal fd, AgeSh::ChildFds.relocate_low(fd)
      # The descriptor is untouched: still open.
      assert LibC.fcntl(fd, LibC::F_GETFD) >= 0
      LibC.close(fd)
    end

    it "moves a descriptor below fd 3 out of the standard streams' range" do
      with_stdio_closed do
        fds = uninitialized LibC::Int[2]
        assert_equal 0, LibC.pipe2(fds, LibC::O_CLOEXEC), "pipe2 failed: #{Errno.value}"
        # With 0-2 closed the pipe took 0 and 1.
        moved = AgeSh::ChildFds.relocate_low(fds[0])
        assert moved >= AgeSh::ChildFds::MIN_CHILD_FD
        # The original number is closed...
        assert_equal(-1, LibC.fcntl(fds[0], LibC::F_GETFD))
        # ...and the new one is the same pipe, still close-on-exec: bytes
        # written at the other end read back from it.
        assert (LibC.fcntl(moved, LibC::F_GETFD) & LibC::FD_CLOEXEC) != 0
        assert_equal 2, LibC.write(fds[1], "ok".to_unsafe, 2)
        buf = Bytes.new(2)
        assert_equal 2, LibC.read(moved, buf.to_unsafe, 2)
        assert_equal "ok", String.new(buf)
        LibC.close(moved)
        LibC.close(fds[1])
      end
    end

    it "spawns a command with working streams when the server's own are closed" do
      marker = "agesh-stdio-#{Random.rand(1_000_000)}"
      # Resolved before the window: the lookup may reach the name service.
      user = spec_user
      result : AgeSh::ExecSession::ExecResult? = nil
      with_stdio_closed do
        result = AgeSh::ExecSession.spawn_with_pipes(
          ["/bin/sh", "-c", "read line; echo \"out:$line\"; echo \"err:$line\" >&2"],
          user,
        )
      end
      exec = result.not_nil!
      stdin_io = IO::FileDescriptor.new(exec.stdin_fd)
      stdout_io = IO::FileDescriptor.new(exec.stdout_fd)
      stderr_io = IO::FileDescriptor.new(exec.stderr_fd)
      begin
        stdin_io.write("#{marker}\n".to_slice)
        stdin_io.close
        stdout_io.read_timeout = 10.seconds
        stderr_io.read_timeout = 10.seconds
        stdout = stdout_io.gets_to_end
        stderr = stderr_io.gets_to_end
        status = AgeSh::UserSession.wait(exec.child_pid)
      ensure
        stdin_io.close rescue nil
        stdout_io.close rescue nil
        stderr_io.close rescue nil
      end

      assert_equal 0, AgeSh::UserSession.exit_code(status), "the child failed: #{stderr.inspect}"
      # The child's fd 0 must be the session's stdin pipe: on a server whose
      # own streams were closed it would have been a descriptor that closes at
      # execve, and `read` would have come up empty.
      assert_equal "out:#{marker}\n", stdout
      assert_equal "err:#{marker}\n", stderr
    end

    # The same for a shell session: the slave PTY the spawn opens would land
    # on a low number when the server's own streams are closed, and the
    # child's dup2 of it onto itself would close the shell's streams.
    it "starts a shell on a pty when the server's own streams are closed" do
      marker = "agesh-pty-stdio-#{Random.rand(1_000_000)}"
      user = spec_user
      # Allocated before the window: the master would otherwise take one of
      # the freed numbers, and the dance's restore would close it.
      master_fd, slave_path = AgeSh::PTY.allocate

      pid = -1
      with_stdio_closed do
        pid = AgeSh::UserSession.spawn_with_master(master_fd, slave_path, user, "xterm", 24_u32, 80_u32)
      end

      io = IO::FileDescriptor.new(master_fd)
      io.sync = true
      begin
        # Type into the shell once it has had a moment to start.
        spawn do
          sleep 200.milliseconds
          io.write("echo #{marker}\n".to_slice) rescue nil
        end

        output = IO::Memory.new
        buf = Bytes.new(4096)
        io.read_timeout = 15.seconds
        loop do
          count = io.read(buf)
          break if count == 0
          output.write(buf[0, count])
          break if output.to_s.includes?(marker)
        end

        assert output.to_s.includes?(marker), "the shell never echoed the marker, got: #{output.inspect}"
      ensure
        io.close rescue nil
        if pid > 0
          LibC.kill(pid, LibC::SIGKILL) rescue nil
          AgeSh::UserSession.wait(pid) rescue nil
        end
      end
    end
  end
{% end %}
