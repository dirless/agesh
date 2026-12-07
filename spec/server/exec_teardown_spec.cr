require "../support/minitest_helper"

# The teardown state machine decides how an exec session ends, so these specs
# drive it with channels instead of a connection, a socket or a fork. The grace
# is injected so a stuck pump is proven stuck in milliseconds, not seconds.
describe AgeSh::Server::ExecTeardown do
  # A child that has already exited, as the wait fiber would report it.
  private def exited_with(status : Int32) : Channel(Int32?)
    channel = Channel(Int32?).new(1)
    channel.send(status)
    channel
  end

  # A child that has not exited and, being pid 0's group, cannot be signalled
  # in these tests: nothing here may take the escalation path by accident.
  private def running_child : Channel(Int32?)
    Channel(Int32?).new(1)
  end

  private def drained(times : Int32) : Channel(Nil)
    done = Channel(Nil).new(times + 1)
    times.times { done.send(nil) }
    done
  end

  describe ".await_exec_end" do
    it "returns the child status once both pumps drained and the child exited" do
      exited = exited_with(0x100)
      status = AgeSh::Server::ExecTeardown.await_exec_end(
        drained(2), exited, 1, grace: 1.millisecond)

      assert_equal 0x100, status
    end

    it "returns the status when both pumps drained before the child exited" do
      exited = exited_with(0x700)
      status = AgeSh::Server::ExecTeardown.await_exec_end(
        drained(2), exited, 1, grace: 1.millisecond)

      assert_equal 0x700, status
    end

    it "still reports the child status when an output pump had to be abandoned" do
      # The child exited, so the pumps should have seen EOF; one did not, and is
      # abandoned. The status is still known, so it is what the client gets: the
      # pump that stayed open cannot change how the command ended.
      done = Channel(Nil).new(3)
      done.send(nil)
      status = AgeSh::Server::ExecTeardown.await_exec_end(
        done, exited_with(0x300), Process.pid.to_i32, pumps: 2, grace: 1.millisecond)

      assert_equal 0x300, status
    end
    it "returns no status when the client disconnects instead of ending the session" do
      # No pump and no child event ever arrives, only the disconnect. The wait
      # must end rather than pin the connection on a child that may keep
      # running, and no status comes back because nobody could receive one.
      # Pid 0 names no signallable group, so the escalation touches nothing.
      disconnected = Channel(Nil).new(1)
      disconnected.send(nil)

      status = AgeSh::Server::ExecTeardown.await_exec_end(
        Channel(Nil).new(1), running_child, 0, disconnected: disconnected, grace: 1.millisecond)

      assert_nil status
    end
  end

  describe ".await_child_exit" do
    it "waits out a child that exits on its own" do
      exited = Channel(Int32?).new(1)
      spawn do
        sleep 5.milliseconds
        exited.send(0x200)
      end

      status = AgeSh::Server::ExecTeardown.await_child_exit(exited, 1, grace: 1.second)
      assert_equal 0x200, status
    end

    it "abandons a child that outlives the escalations" do
      status = AgeSh::Server::ExecTeardown.await_child_exit(
        running_child, Process.pid.to_i32, grace: 1.millisecond)

      assert_nil status
    end
  end

  describe ".drain_pumps" do
    it "returns once every pump has signalled" do
      AgeSh::Server::ExecTeardown.drain_pumps(drained(2), 2, 1, grace: 1.millisecond)
    end

    it "returns once a pump that will not finish has been abandoned" do
      # One of two pumps signalled, the other never will.
      AgeSh::Server::ExecTeardown.drain_pumps(drained(1), 2, Process.pid.to_i32, grace: 1.millisecond)
    end
  end

  describe ".receive_within" do
    it "is false when nothing arrives in time" do
      refute AgeSh::Server::ExecTeardown.receive_within(Channel(Nil).new(1), 1.millisecond)
    end

    it "is true when a value is already waiting" do
      channel = Channel(Nil).new(1)
      channel.send(nil)

      assert AgeSh::Server::ExecTeardown.receive_within(channel, 1.millisecond)
    end
  end

  describe ".terminate_child" do
    it "reaps a child that is already gone" do
      # A wait on a pid this process never forked reports immediately, so the
      # escalation path is not reached and the call returns quickly.
      AgeSh::Server::ExecTeardown.terminate_child(Process.pid.to_i32, grace: 20.milliseconds)
    end

    it "kills a real child that ignores its chance to exit" do
      info = AgeSh::UserInfo.new(ENV["USER"]? || "nobody", LibC.getuid, LibC.getgid, "/", nil)
      child = AgeSh::ExecSession.spawn_with_pipes(["sleep", "30"], info)
      pid = child.child_pid

      LibC.close(child.stdin_fd)
      LibC.close(child.stdout_fd)
      LibC.close(child.stderr_fd)
      AgeSh::Server::ExecTeardown.terminate_child(pid, grace: 50.milliseconds)

      # The child must be gone: its process is either reaped already or being
      # reaped by the runtime's SIGCHLD handler, so a signal to it is a no-op
      # and must not raise.
      AgeSh::Server::ExecTeardown.signal_group(pid, 0)
    end
  end

  describe ".child_alive?" do
    it "is true for a child that is still running" do
      assert AgeSh::Server::ExecTeardown.child_alive?(Process.pid.to_i32)
    end

    it "is false for a pid that has already been reaped" do
      pid = LibC.fork
      LibC._exit(0) if pid == 0
      AgeSh::UserSession.wait(pid)

      refute AgeSh::Server::ExecTeardown.child_alive?(pid)
    end

    it "is false for a pid that was never a process" do
      refute AgeSh::Server::ExecTeardown.child_alive?(0)
      refute AgeSh::Server::ExecTeardown.child_alive?(-1)
    end
  end

  describe ".signal_group" do
    it "does nothing for a child that is already reaped" do
      # A recycled pid would put the signal into somebody else's process group,
      # so the escalation stops at a child that no longer exists.
      pid = LibC.fork
      LibC._exit(0) if pid == 0
      AgeSh::UserSession.wait(pid)

      AgeSh::Server::ExecTeardown.signal_group(pid, LibC::SIGKILL)
    end
  end

  describe ".group_leader?" do
    it "is true for a session child that called setsid" do
      info = AgeSh::UserInfo.new(ENV["USER"]? || "nobody", LibC.getuid, LibC.getgid, "/", nil)
      child = AgeSh::ExecSession.spawn_with_pipes(["sleep", "30"], info)
      pid = child.child_pid

      begin
        # The child has to reach its setsid before it leads a group of its own,
        # so the check is retried for a moment instead of racing the fork.
        deadline = Time.instant + 2.seconds
        until AgeSh::Server::ExecTeardown.group_leader?(pid) || Time.instant > deadline
          sleep 1.millisecond
        end

        assert AgeSh::Server::ExecTeardown.group_leader?(pid)
      ensure
        LibC.close(child.stdin_fd)
        LibC.close(child.stdout_fd)
        LibC.close(child.stderr_fd)
        AgeSh::Server::ExecTeardown.terminate_child(pid, grace: 50.milliseconds)
      end
    end

    it "is false for a process that is not its own group leader" do
      # A plain fork stays in the spec process's group, so its pid and its group
      # id differ: a recycled pid in that state must never be signalled.
      pid = LibC.fork
      if pid == 0
        LibC.kill(LibC.getpid, LibC::SIGSTOP)
        LibC._exit(0)
      end

      begin
        refute AgeSh::Server::ExecTeardown.group_leader?(pid)
      ensure
        LibC.kill(pid, LibC::SIGKILL) rescue nil
        AgeSh::UserSession.wait(pid) rescue nil
      end
    end

    it "is false for a pid that cannot name a group" do
      refute AgeSh::Server::ExecTeardown.group_leader?(0)
      refute AgeSh::Server::ExecTeardown.group_leader?(-1)
    end
  end
end
