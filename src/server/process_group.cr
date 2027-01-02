module AgeSh
  module Server
    # The process group of a session child, signallable after the child has
    # been reaped.
    #
    # Crystal's SIGCHLD handler reaps every child as soon as it exits, so the
    # group cannot be signalled "before the reap". A number would not do
    # afterwards: once the group is empty it can be given to somebody else. A
    # pidfd refers to the process itself, never to a later owner of its number,
    # and Linux 6.9 can signal the group that process led through it.
    #
    # Where that is not available the signal falls back to
    # `ExecTeardown.signal_group`, which only reaches the group while the
    # leader is still there, so background processes of an exited leader are
    # left running.
    class ProcessGroup
      # The numbers are the same on every Linux architecture Crystal supports.
      SYS_PIDFD_SEND_SIGNAL = 424
      SYS_PIDFD_OPEN        = 434
      SIGNAL_PROCESS_GROUP  = 1_u32 << 2

      getter pid : Int32

      # Must be called straight after the fork, before anything that yields:
      # until then the child cannot have been reaped, so the pid is still its.
      def initialize(@pid : Int32)
        @fd = -1
        @open_errno = 0
        @closed = false
        {% if flag?(:linux) %}
          if @pid > 0
            opened = LibC.syscall(LibC::Long.new(SYS_PIDFD_OPEN), @pid, 0_u32)
            if opened < 0
              @open_errno = Errno.value.value
            else
              @fd = opened.to_i32
            end
          else
            @open_errno = Errno::EBADF.value
          end
        {% end %}
      end

      # Whether this kernel can signal a group through a pidfd.
      def self.supported? : Bool
        group = new(Process.pid.to_i32)
        # Signal 0 delivers nothing. ESRCH means the flag was understood but
        # this process does not lead a group.
        result = group.send_signal(0)
        group.close
        result == 0 || result == Errno::ESRCH.value
      end

      def signal(signal : Int32) : Nil
        return if @closed
        result = send_signal(signal)
        if result == Errno::ESRCH.value && @fd >= 0
          # ESRCH means the child leads no process group: its setsid failed
          # (issue #166) and it runs in the server's group, which must not be
          # signalled. The pidfd still names the child itself, so signal it
          # directly rather than leave it running.
          send_self_signal(signal)
          return
        end
        return unless result == Errno::EINVAL.value || result == Errno::ENOSYS.value ||
                      (@fd < 0 && (@open_errno == Errno::EMFILE.value || @open_errno == Errno::ENFILE.value))
        ExecTeardown.signal_group(@pid, signal)
      end

      def close : Nil
        return if @closed
        LibC.close(@fd) if @fd >= 0
        @fd = -1
        @closed = true
      end

      # 0 on success, otherwise the errno.
      protected def send_signal(signal : Int32) : Int32
        send_syscall(signal, group: true)
      end

      # Signals the process itself instead of the group it would lead, for
      # the ESRCH non-leader case.
      protected def send_self_signal(signal : Int32) : Int32
        send_syscall(signal, group: false)
      end

      private def send_syscall(signal : Int32, group : Bool) : Int32
        {% if flag?(:linux) %}
          return Errno::EBADF.value if @closed
          return @open_errno if @fd < 0
          result = LibC.syscall(LibC::Long.new(SYS_PIDFD_SEND_SIGNAL), @fd, signal,
            Pointer(Void).null, group ? SIGNAL_PROCESS_GROUP : 0_u32)
          result == 0 ? 0 : Errno.value.value
        {% else %}
          Errno::ENOSYS.value
        {% end %}
      end
    end
  end
end
