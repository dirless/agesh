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
  end
{% end %}
