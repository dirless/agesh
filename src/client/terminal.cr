module AgeSh
  module Client
    # Manages the local terminal: raw mode, winsize, and handing the tty back
    # across an external SIGTSTP so a suspended client never leaves it raw.
    module Terminal
      @@winsize_rows : UInt32 = 24
      @@winsize_cols : UInt32 = 80
      @@saved_termios : LibC::Termios = LibC::Termios.new
      @@saved_fd : Int32 = 0
      @@termios_saved : Bool = false

      # Set while the client is suspended in raw mode, so the SIGCONT trap
      # knows to put the terminal back into raw once the process continues.
      @@suspended : Bool = false

      # The signal traps run on fibers of their own and, under `--threads`,
      # concurrently with the ensure of `raw`. The state they and `raw` share
      # is only ever touched under this lock, so a SIGCONT landing in the
      # window between the session ending and the traps being reset finds the
      # state already cleared and leaves the terminal cooked instead of
      # switching it back to raw.
      STATE_LOCK = Mutex.new

      # The hook `hook_ensure` installs, called in the ensure of `raw` with
      # the state cleared and the traps still armed.
      @@ensure_hook : Proc(Nil)?

      # Signals that would otherwise kill the client with the terminal in raw
      # mode. Process.on_terminate leaves SIGQUIT out and reports no exit
      # status, so the signals are trapped here instead.
      TRAPPED_SIGNALS = [Signal::TERM, Signal::HUP, Signal::INT, Signal::QUIT] of Signal

      # TCSAFLUSH, not TCSANOW: switching a raw terminal back leaves whatever
      # the user typed ahead in the input queue, and the shell that takes the
      # terminal over next would read it as its own command line.
      RESTORE_ACTION = LibC::TCSAFLUSH

      # Steps `raw` took, appended only while `record_steps` is active. The
      # order is invisible from outside the process, and it is the order that
      # keeps a fatal signal from leaving the terminal raw, so the spec
      # observes it from inside.
      @@steps : Array(Symbol)?

      # Save current terminal state and enter raw mode on `fd`.
      # Yields to the block, then restores the terminal on exit.
      # Also traps TERM/HUP/INT/QUIT so the terminal is always restored, and
      # TSTP/CONT so an external suspend hands the tty back instead of
      # leaving it raw while the client is stopped.
      def self.raw(fd : Int32 = 0, &)
        original = LibC::Termios.new
        if LibC.tcgetattr(fd, pointerof(original)) != 0
          raise Error.new("Failed to get terminal attributes")
        end

        # The state is saved before the switch so the handler can restore it
        # from the first instant a handler exists. Restoring attributes that
        # were never changed is a no-op.
        STATE_LOCK.synchronize do
          @@saved_termios = original
          @@saved_fd = fd
          @@termios_saved = true
        end

        # Traps before the switch: a fatal signal landing in between would
        # otherwise leave the terminal raw with no handler left to fix it.
        trap_termination_signals
        trap_suspend_signals
        step(:traps)

        raw = raw_flags(original)
        if LibC.tcsetattr(fd, LibC::TCSANOW, pointerof(raw)) != 0
          STATE_LOCK.synchronize { @@termios_saved = false }
          reset_traps
          raise Error.new("Failed to set terminal to raw mode")
        end
        step(:attributes)

        # Get initial window size
        update_winsize(fd)

        begin
          yield
        ensure
          # The suspend flag is cleared under the same lock as the restore, so
          # a SIGCONT trap fiber that lands in this window finds the state
          # already cleared and cannot switch the terminal back to raw.
          STATE_LOCK.synchronize do
            @@suspended = false
            restore_locked
          end
          # Still before reset_traps: the CONT trap is armed until then, which
          # is exactly the window a late SIGCONT can run in.
          @@ensure_hook.try &.call
          reset_traps
        end
      end

      # The raw-mode attributes built from `original`: cfmakeraw's flag
      # clearing, so no control character (^C, ^V/LNEXT, ^O/VDISCARD, ^S) is
      # eaten by the local line discipline, plus VMIN/VTIME so a read returns
      # as soon as one byte is there. Pure, so the flags are checkable without
      # a terminal.
      def self.raw_flags(original : LibC::Termios) : LibC::Termios
        raw = original
        raw.c_iflag &= ~(LibC::IGNBRK | LibC::BRKINT | LibC::PARMRK | LibC::ISTRIP |
                         LibC::INLCR | LibC::IGNCR | LibC::ICRNL | LibC::IXON)
        raw.c_oflag &= ~LibC::OPOST
        raw.c_lflag &= ~(LibC::ECHO | LibC::ECHONL | LibC::ICANON | LibC::ISIG | LibC::IEXTEN)
        raw.c_cflag &= ~(LibC::CSIZE | LibC::PARENB)
        raw.c_cflag |= LibC::CS8
        raw.c_cc[LibC::VMIN] = 1
        raw.c_cc[LibC::VTIME] = 0
        raw
      end

      # Exit status the shell reports for a process killed by `signal_number`.
      def self.signal_exit_code(signal_number : Int32) : Int32
        128 + signal_number
      end

      # A signal that would otherwise kill the client while the terminal is in
      # raw mode: put the terminal back, then report the conventional status.
      private def self.terminate(signal : Signal) : NoReturn
        restore
        LibC._exit(signal_exit_code(signal.value))
      end

      # An external SIGTSTP while raw: hand the terminal back to the shell that
      # is about to take it over, then stop the process for real. ISIG is
      # cleared in raw mode, so the user cannot Ctrl-Z the client, but another
      # process can still `kill -TSTP` it. Restoring first means the shell
      # never inherits a raw tty; SIGSTOP is untrappable and stops the whole
      # process, and the SIGCONT trap below re-enters raw on `fg`. The SIGTSTP
      # trap is left armed, so a second suspend behaves the same way.
      private def self.suspend : Nil
        restore
        mark_suspended
        LibC.kill(LibC.getpid, LibC::SIGSTOP)
        # Reached only once the process has been continued. The SIGCONT trap
        # re-enters raw and clears @@suspended, so there is nothing to redo.
        nil
      end

      # The state change the SIGTSTP trap makes before it stops the process.
      private def self.mark_suspended : Nil
        STATE_LOCK.synchronize { @@suspended = true }
      end

      # SIGCONT after a suspend: the terminal was cooked for the shell while
      # stopped, so put it back into raw before the session carries on.
      private def self.continue_raw : Nil
        STATE_LOCK.synchronize { continue_raw_locked }
      end

      # The body of the SIGCONT trap, for the trap fiber and the spec hook to
      # run under STATE_LOCK. A no-op unless the suspend flag is still set:
      # once the session has ended, the ensure of `raw` clears it, so a SIGCONT
      # that lands late leaves the terminal cooked.
      private def self.continue_raw_locked : Nil
        return unless @@suspended
        @@suspended = false
        raw = raw_flags(@@saved_termios)
        if LibC.tcsetattr(@@saved_fd, LibC::TCSANOW, pointerof(raw)) == 0
          @@termios_saved = true
        end
      end

      private def self.trap_termination_signals : Nil
        TRAPPED_SIGNALS.each do |signal|
          signal.trap { terminate(signal) }
        end
      end

      private def self.trap_suspend_signals : Nil
        Signal::TSTP.trap { suspend }
        Signal::CONT.trap { continue_raw }
      end

      private def self.reset_traps : Nil
        TRAPPED_SIGNALS.each(&.reset)
        Signal::TSTP.reset
        Signal::CONT.reset
      end

      # Runs the block with step recording on and returns the steps `raw` took,
      # in order. Used by the spec to check that the signal traps are installed
      # before the tty is switched.
      def self.record_steps(&) : Array(Symbol)
        steps = [] of Symbol
        @@steps = steps
        begin
          yield
        ensure
          @@steps = nil
        end
        steps
      end

      # Runs the block with the SIGTSTP trap's state change applied inside raw
      # mode — the tty handed back and the suspend flag set — without stopping
      # the process. Used by the spec to check a session that ended while
      # suspended. Like `record_steps`, spec-only.
      def self.simulate_suspend : Nil
        restore
        mark_suspended
      end

      # Runs the SIGCONT trap as it would run from its own fiber: under
      # STATE_LOCK, with the suspend flag checked there. A no-op once the
      # session has ended, because the ensure of `raw` clears the flag before
      # the traps are reset.
      def self.late_sigcont : Nil
        STATE_LOCK.synchronize { continue_raw_locked }
      end

      # Runs the block with `hook` installed in the ensure of `raw`, called
      # after the suspend state is cleared and the terminal restored but
      # before the traps are reset — the window a late SIGCONT can still run
      # in. Used by the spec; like `record_steps`, spec-only.
      def self.hook_ensure(hook : -> Nil, &)
        @@ensure_hook = hook
        begin
          yield
        ensure
          @@ensure_hook = nil
        end
      end

      private def self.step(name : Symbol) : Nil
        @@steps.try &.<<(name)
        nil
      end

      # Restore saved terminal attributes (safe to call multiple times).
      def self.restore : Nil
        STATE_LOCK.synchronize { restore_locked }
      end

      # The body of `restore`, for callers that already hold STATE_LOCK.
      private def self.restore_locked : Nil
        return unless @@termios_saved
        orig = @@saved_termios
        LibC.tcsetattr(@@saved_fd, RESTORE_ACTION, pointerof(orig))
        @@termios_saved = false
      end

      # Get current window size.
      def self.winsize : {UInt32, UInt32}
        {@@winsize_rows, @@winsize_cols}
      end

      # Update cached window size from the actual terminal.
      def self.update_winsize(fd : Int32 = 0) : Nil
        ws = PTY::Winsize.new
        if LibC.ioctl(fd, LibC::TIOCGWINSZ, pointerof(ws).as(Void*)) == 0
          @@winsize_rows = ws.ws_row.to_u32
          @@winsize_cols = ws.ws_col.to_u32
        end
      end

      # Only a plain terminal name (the shape the server accepts for TERM) is
      # passed on; a broken or hostile $TERM falls back instead of reaching a
      # log line or the session environment as a path or control characters.
      TERM_NAME     = /\A[A-Za-z0-9][A-Za-z0-9_.@+-]{0,63}\z/
      FALLBACK_TERM = "xterm-256color"

      def self.term_type : String
        term = ENV.fetch("TERM", "")
        term.valid_encoding? && term.matches?(TERM_NAME) ? term : FALLBACK_TERM
      end
    end
  end
end
