require "../support/minitest_helper"

# A ProcessGroup whose `send_signal` returns a fixed errno, standing in for
# what a kernel without pidfd group signalling reports. The real pid lets the
# fallback have a child to reach.
module StubbedKernel
  class Handle < AgeSh::Server::ProcessGroup
    def initialize(pid : Int32, @errno : Int32)
      super(pid)
    end

    protected def send_signal(signal : Int32) : Int32
      @errno
    end
  end
end

# A ProcessGroup whose `pidfd_open` failed, standing in for FD exhaustion:
# no descriptor was ever obtained and the open's errno is all `send_signal`
# can report. The real open runs in `super`, so any descriptor it obtained is
# closed again before the stub takes over.
module StubbedOpenFailure
  class Handle < AgeSh::Server::ProcessGroup
    def initialize(pid : Int32, @open_failure : Int32)
      super(pid)
      if (opened = @fd) >= 0
        LibC.close(opened)
      end
      @fd = -1
      @open_errno = @open_failure
    end
  end
end

# The pid-based fallback is observable only against a child that is alive and
# still leads its group, so every case here drives a real exec child through
# the handle and watches whether the runtime reaps it.
describe AgeSh::Server::ProcessGroup do
  private def spawn_group_leader : AgeSh::ExecSession::ExecResult
    info = AgeSh::UserInfo.new(ENV["USER"]? || "nobody", LibC.getuid, LibC.getgid, "/", nil)
    child = AgeSh::ExecSession.spawn_with_pipes(["sleep", "30"], info)
    # The child calls setsid itself, so the fallback checks pass only once it
    # leads its group; wait for that instead of racing the fork.
    deadline = Time.instant + 2.seconds
    until AgeSh::Server::ExecTeardown.group_leader?(child.child_pid) || Time.instant > deadline
      sleep 1.millisecond
    end
    child
  end

  private def release(child : AgeSh::ExecSession::ExecResult) : Nil
    LibC.close(child.stdin_fd) rescue nil
    LibC.close(child.stdout_fd) rescue nil
    LibC.close(child.stderr_fd) rescue nil
    AgeSh::Server::ExecTeardown.terminate_child(child.child_pid, grace: 50.milliseconds)
    child.group.close
  end

  # Whether the child died within the given time. The runtime reaps the child
  # as soon as it exits, so a dead child here was signalled by number: only
  # the pid-based fallback reaches a group this way.
  private def dies_within?(pid : Int32, span : Time::Span) : Bool
    deadline = Time.instant + span
    while AgeSh::Server::ExecTeardown.child_alive?(pid) && Time.instant < deadline
      sleep 5.milliseconds
    end
    !AgeSh::Server::ExecTeardown.child_alive?(pid)
  end

  it "sends nothing through a closed handle" do
    child = spawn_group_leader
    begin
      child.group.close
      child.group.signal(LibC::SIGKILL)
      refute dies_within?(child.child_pid, 200.milliseconds),
        "a closed handle fell back to the pid-based kill"
    ensure
      release(child)
    end
  end

  it "falls back when the kernel has no pidfds" do
    child = spawn_group_leader
    handle = StubbedKernel::Handle.new(child.child_pid, Errno::ENOSYS.value)
    begin
      handle.signal(LibC::SIGKILL)
      assert dies_within?(child.child_pid, 2.seconds),
        "the fallback never reached the child's group"
    ensure
      handle.close
      release(child)
    end
  end

  it "falls back when the kernel does not know the group flag" do
    child = spawn_group_leader
    handle = StubbedKernel::Handle.new(child.child_pid, Errno::EINVAL.value)
    begin
      handle.signal(LibC::SIGKILL)
      assert dies_within?(child.child_pid, 2.seconds),
        "the fallback never reached the child's group"
    ensure
      handle.close
      release(child)
    end
  end

  it "does not fall back on an errno that is not about kernel support" do
    child = spawn_group_leader
    handle = StubbedKernel::Handle.new(child.child_pid, Errno::EBADF.value)
    begin
      handle.signal(LibC::SIGKILL)
      refute dies_within?(child.child_pid, 200.milliseconds),
        "an EBADF errno took the pid-based fallback"
    ensure
      handle.close
      release(child)
    end
  end

  {% if flag?(:linux) %}
    it "signals the process itself when the kernel says it leads no group" do
      # ESRCH from the group flag means the child's setsid failed (issue
      # #166): it runs in the server's group, which must not be signalled, so
      # the handle has to reach the process itself through the pidfd.
      child = spawn_group_leader
      handle = StubbedKernel::Handle.new(child.child_pid, Errno::ESRCH.value)
      begin
        handle.signal(LibC::SIGKILL)
        assert dies_within?(child.child_pid, 2.seconds),
          "the ESRCH non-leader case left the child running"
      ensure
        handle.close
        release(child)
      end
    end
  {% end %}

  it "falls back when pidfd_open failed with EMFILE" do
    child = spawn_group_leader
    handle = StubbedOpenFailure::Handle.new(child.child_pid, Errno::EMFILE.value)
    begin
      handle.signal(LibC::SIGKILL)
      assert dies_within?(child.child_pid, 2.seconds),
        "the fallback never reached the child's group"
    ensure
      handle.close
      release(child)
    end
  end

  it "falls back when pidfd_open failed with ENFILE" do
    child = spawn_group_leader
    handle = StubbedOpenFailure::Handle.new(child.child_pid, Errno::ENFILE.value)
    begin
      handle.signal(LibC::SIGKILL)
      assert dies_within?(child.child_pid, 2.seconds),
        "the fallback never reached the child's group"
    ensure
      handle.close
      release(child)
    end
  end

  it "sends nothing through a closed handle even when the open failed" do
    child = spawn_group_leader
    handle = StubbedOpenFailure::Handle.new(child.child_pid, Errno::EMFILE.value)
    begin
      handle.close
      handle.signal(LibC::SIGKILL)
      refute dies_within?(child.child_pid, 200.milliseconds),
        "a closed open-failure handle fell back to the pid-based kill"
    ensure
      handle.close
      release(child)
    end
  end
end
