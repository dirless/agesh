module AgeSh
  module Server
    # The exit-wait and kill state machine an exec session runs at teardown.
    #
    # It lives on its own so the parts that are easy to get wrong (which side
    # ends the session, how long a stuck pump is tolerated, when a process
    # group is signalled) can be exercised without a Connection, a socket, or
    # a fork. Nothing here blocks longer than the grace it is given.
    module ExecTeardown
      DEFAULT_GRACE = 2.seconds

      # Waits for the exec session to end: both output pumps drained and the
      # child reaped, in either order. A child that exited while a grandchild
      # still holds the pipes open keeps the pumps blocked, so its exit starts
      # a grace period and the process group is signalled after it. Returns the
      # child's raw wait status, or nil when it had to be abandoned.
      def self.await_exec_end(
        done : Channel(Nil),
        exited : Channel(Int32?),
        child_pid : Int32,
        pumps : Int32 = 2,
        grace : Time::Span = DEFAULT_GRACE,
      ) : Int32?
        status : Int32? = nil
        child_exited = false

        while pumps > 0 && !child_exited
          select
          when done.receive
            pumps -= 1
          when result = exited.receive
            child_exited = true
            status = result
          end
        end

        if pumps > 0
          drain_pumps(done, pumps, child_pid, grace)
        elsif !child_exited
          status = await_child_exit(exited, child_pid, grace)
        end

        status
      end

      # Every output pump drained but the child still runs: wait for it, and
      # make sure one that never exits is terminated instead of pinning the
      # connection forever.
      def self.await_child_exit(
        exited : Channel(Int32?),
        child_pid : Int32,
        grace : Time::Span = DEFAULT_GRACE,
      ) : Int32?
        kill_stage = 0

        loop do
          select
          when result = exited.receive
            return result
          when timeout(grace)
            kill_stage += 1
            case kill_stage
            when 1
              Logger.debug("Exec child pid=#{child_pid} still running, sending SIGTERM to its group")
              signal_group(child_pid, LibC::SIGTERM)
            when 2
              signal_group(child_pid, LibC::SIGKILL)
            else
              Logger.debug("Abandoning wait for exec child pid=#{child_pid}")
              return
            end
          end
        end
      end

      # The child has exited but `pumps` output fibers are still blocked on a
      # pipe a grandchild inherited. Signalling the process group closes those
      # write ends so the pumps see EOF; a pump that still does not finish is
      # abandoned, and the caller closes its IO.
      def self.drain_pumps(
        done : Channel(Nil),
        pumps : Int32,
        child_pid : Int32,
        grace : Time::Span = DEFAULT_GRACE,
      ) : Nil
        remaining = pumps
        kill_stage = 0

        while remaining > 0
          select
          when done.receive
            remaining -= 1
          when timeout(grace)
            kill_stage += 1
            case kill_stage
            when 1
              Logger.debug("Exec output still open after child exit, sending SIGTERM to group #{child_pid}")
              signal_group(child_pid, LibC::SIGTERM)
            when 2
              signal_group(child_pid, LibC::SIGKILL)
            else
              Logger.debug("Abandoning exec output pumps")
              return
            end
          end
        end
      end

      # Terminates a child that will not exit on its own: SIGTERM to its group,
      # then SIGKILL, reaping it in the same channel the caller waits on.
      def self.terminate_child(pid : Int32, grace : Time::Span = DEFAULT_GRACE) : Nil
        status = Channel(Int32?).new(1)
        spawn do
          status.send(UserSession.wait(pid))
        rescue ex
          Logger.debug("Child wait fiber error: #{ex.message}")
          status.send(nil)
        end

        return if receive_within(status, grace)

        signal_group(pid, LibC::SIGTERM)
        return if receive_within(status, grace)

        signal_group(pid, LibC::SIGKILL)
        receive_within(status, grace)
        nil
      end

      # Sends a signal to a child's whole process group. Both session types
      # call setsid in the child, so its pid is also its process group id.
      #
      # The signal only goes out while the pid still names our child. Once the
      # runtime has reaped it the pid, and with it the group id, can belong to
      # somebody else entirely, and the escalation must not fire blind. The check
      # is itself a race, but it narrows the window from the whole grace period
      # down to the two system calls.
      def self.signal_group(pid : Int32, signal : Int32) : Nil
        return unless child_alive?(pid)
        LibC.kill(-pid, signal)
        nil
      end

      # Whether a process with `pid` still exists: kill(pid, 0) succeeds for a
      # running child and for an unreaped zombie, and fails with ESRCH once the
      # runtime has reaped it. EPERM still means a process is there.
      def self.child_alive?(pid : Int32) : Bool
        return false if pid <= 0
        LibC.kill(pid, 0) == 0 || Errno.value == Errno::EPERM
      end

      # Waits at most `grace` for one value from `channel`.
      def self.receive_within(channel : Channel(T), grace : Time::Span) : Bool forall T
        select
        when channel.receive
          true
        when timeout(grace)
          false
        end
      end
    end
  end
end
