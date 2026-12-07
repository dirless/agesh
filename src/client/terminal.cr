module AgeSh
  module Client
    # Manages the local terminal: raw mode, winsize, SIGWINCH handling.
    module Terminal
      @@winsize_rows : UInt32 = 24
      @@winsize_cols : UInt32 = 80
      @@saved_termios : LibC::Termios = LibC::Termios.new
      @@termios_saved : Bool = false

      # Signals that would otherwise kill the client with the terminal in raw
      # mode. Process.on_terminate leaves SIGQUIT out and reports no exit
      # status, so the signals are trapped here instead.
      TRAPPED_SIGNALS = [Signal::TERM, Signal::HUP, Signal::INT, Signal::QUIT] of Signal

      # Save current terminal state and enter raw mode.
      # Yields to the block, then restores the terminal on exit.
      # Also traps TERM/HUP/INT/QUIT so the terminal is always restored.
      def self.raw(&)
        original = LibC::Termios.new
        if LibC.tcgetattr(0, pointerof(original)) != 0
          raise Error.new("Failed to get terminal attributes")
        end

        raw = raw_flags(original)

        if LibC.tcsetattr(0, LibC::TCSANOW, pointerof(raw)) != 0
          raise Error.new("Failed to set terminal to raw mode")
        end

        @@saved_termios = original
        @@termios_saved = true

        # Get initial window size
        update_winsize

        trap_termination_signals

        begin
          yield
        ensure
          restore
          Signal::TERM.reset
          Signal::HUP.reset
          Signal::INT.reset
          Signal::QUIT.reset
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

      private def self.trap_termination_signals : Nil
        TRAPPED_SIGNALS.each do |signal|
          signal.trap { terminate(signal) }
        end
      end

      # Restore saved terminal attributes (safe to call multiple times).
      def self.restore : Nil
        return unless @@termios_saved
        orig = @@saved_termios
        LibC.tcsetattr(0, LibC::TCSANOW, pointerof(orig))
        @@termios_saved = false
      end

      # Get current window size.
      def self.winsize : {UInt32, UInt32}
        {@@winsize_rows, @@winsize_cols}
      end

      # Update cached window size from the actual terminal.
      def self.update_winsize : Nil
        ws = PTY::Winsize.new
        if LibC.ioctl(0, LibC::TIOCGWINSZ, pointerof(ws).as(Void*)) == 0
          @@winsize_rows = ws.ws_row.to_u32
          @@winsize_cols = ws.ws_col.to_u32
        end
      end

      # Get the TERM environment variable.
      def self.term_type : String
        ENV.fetch("TERM", "xterm-256color")
      end
    end
  end
end
