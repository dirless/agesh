require "../support/minitest_helper"

# $TERM is process-wide state; save and restore it around each case.
private def with_term(value : String?, &)
  previous = ENV.fetch("TERM", nil)
  value.nil? ? ENV.delete("TERM") : (ENV["TERM"] = value)
  begin
    yield
  ensure
    previous.nil? ? ENV.delete("TERM") : (ENV["TERM"] = previous)
  end
end

# The client exits with the shell convention 128+n when a signal ends it, so a
# wrapper such as ssh or a shell can still tell a killed client from a clean one.
describe AgeSh::Client::Terminal do
  it "maps each trapped signal to 128+n" do
    assert_equal 143, AgeSh::Client::Terminal.signal_exit_code(Signal::TERM.value)
    assert_equal 129, AgeSh::Client::Terminal.signal_exit_code(Signal::HUP.value)
    assert_equal 130, AgeSh::Client::Terminal.signal_exit_code(Signal::INT.value)
    assert_equal 131, AgeSh::Client::Terminal.signal_exit_code(Signal::QUIT.value)
  end

  # Attributes as a cooked terminal hands them over: every flag raw mode is
  # meant to take away is set, as are the ones it must leave alone.
  private def cooked_termios : LibC::Termios
    termios = LibC::Termios.new
    termios.c_iflag |= LibC::IGNBRK | LibC::BRKINT | LibC::PARMRK | LibC::ISTRIP |
                       LibC::INLCR | LibC::IGNCR | LibC::ICRNL | LibC::IXON
    termios.c_oflag |= LibC::OPOST
    termios.c_lflag |= LibC::ECHO | LibC::ECHONL | LibC::ICANON | LibC::ISIG | LibC::IEXTEN
    termios.c_cflag |= LibC::CSIZE | LibC::PARENB | LibC::CLOCAL
    termios.c_cc[LibC::VMIN] = 60
    termios.c_cc[LibC::VTIME] = 9
    termios
  end

  describe ".raw_flags" do
    it "clears every input flag the line discipline must stop acting on" do
      raw = AgeSh::Client::Terminal.raw_flags(cooked_termios)

      refute raw.c_iflag.bits_set?(LibC::IGNBRK)
      refute raw.c_iflag.bits_set?(LibC::BRKINT)
      refute raw.c_iflag.bits_set?(LibC::PARMRK)
      refute raw.c_iflag.bits_set?(LibC::ISTRIP)
      refute raw.c_iflag.bits_set?(LibC::INLCR)
      refute raw.c_iflag.bits_set?(LibC::IGNCR)
      refute raw.c_iflag.bits_set?(LibC::ICRNL)
      refute raw.c_iflag.bits_set?(LibC::IXON)
    end

    it "clears OPOST so output is not rewritten" do
      raw = AgeSh::Client::Terminal.raw_flags(cooked_termios)

      refute raw.c_oflag.bits_set?(LibC::OPOST)
    end

    it "clears the local flags that echo, edit and signal" do
      raw = AgeSh::Client::Terminal.raw_flags(cooked_termios)

      refute raw.c_lflag.bits_set?(LibC::ECHO)
      refute raw.c_lflag.bits_set?(LibC::ECHONL)
      refute raw.c_lflag.bits_set?(LibC::ICANON)
      refute raw.c_lflag.bits_set?(LibC::ISIG)
      refute raw.c_lflag.bits_set?(LibC::IEXTEN)
    end

    it "selects eight bit characters with no parity" do
      raw = AgeSh::Client::Terminal.raw_flags(cooked_termios)

      refute raw.c_cflag.bits_set?(LibC::PARENB)
      # CSIZE is the character-size mask and CS8 is the only size it may keep.
      # On the platforms here CSIZE == CS8, so the mask form is what proves a
      # five, six or seven bit setting is gone.
      assert_equal LibC::CS8, raw.c_cflag & LibC::CSIZE
    end

    it "makes a read return as soon as one byte is there" do
      raw = AgeSh::Client::Terminal.raw_flags(cooked_termios)

      assert_equal 1_u8, raw.c_cc[LibC::VMIN]
      assert_equal 0_u8, raw.c_cc[LibC::VTIME]
    end

    {% if LibC.has_constant?(:CLOCAL) %}
      it "leaves a flag it does not own alone and does not touch the caller's copy" do
        original = cooked_termios
        raw = AgeSh::Client::Terminal.raw_flags(original)

        assert raw.c_cflag.bits_set?(LibC::CLOCAL)
        # The saved attributes are what restore puts back, so they must survive.
        assert original.c_lflag.bits_set?(LibC::ECHO)
        assert original.c_cflag.bits_set?(LibC::PARENB)
      end
    {% end %}
  end

  describe ".restore" do
    it "is a no-op that does not raise when nothing was saved" do
      # The path taken when raw mode failed before it could save anything: fd 0
      # need not be a terminal, so an unconditional tcsetattr must not happen.
      AgeSh::Client::Terminal.restore
      AgeSh::Client::Terminal.restore
    end

    it "flushes the typed-ahead input instead of leaving it for the shell" do
      # TCSANOW would hand whatever the user typed during the session to the
      # shell that gets the terminal back, as if it were a command line.
      assert_equal LibC::TCSAFLUSH, AgeSh::Client::Terminal::RESTORE_ACTION
      refute_equal LibC::TCSANOW, AgeSh::Client::Terminal::RESTORE_ACTION
    end
  end

  # A real terminal, so the ordering, the switch and the restore are checked
  # against the kernel rather than against a stub.
  describe ".raw" do
    private def with_pty(&)
      master_fd, slave_path = AgeSh::PTY.allocate
      master = IO::FileDescriptor.new(master_fd)
      slave = File.open(slave_path, "r+")
      begin
        yield master, slave
      ensure
        master.close rescue nil
        slave.close rescue nil
      end
    end

    private def termios_of(fd : Int32) : LibC::Termios
      termios = LibC::Termios.new
      assert_equal 0, LibC.tcgetattr(fd, pointerof(termios))
      termios
    end

    it "installs the signal traps before switching the terminal to raw" do
      with_pty do |_master, slave|
        steps = AgeSh::Client::Terminal.record_steps do
          AgeSh::Client::Terminal.raw(fd: slave.fd) { }
        end

        # Traps first: a TERM arriving between the switch and the trap install
        # would kill the client with the terminal still raw.
        assert_equal [:traps, :attributes], steps
      end
    end

    it "leaves the terminal raw for the block and cooked again afterwards" do
      with_pty do |_master, slave|
        AgeSh::Client::Terminal.raw(fd: slave.fd) do
          inside = termios_of(slave.fd)
          refute inside.c_lflag.bits_set?(LibC::ICANON)
          refute inside.c_lflag.bits_set?(LibC::ECHO)
          assert_equal 1_u8, inside.c_cc[LibC::VMIN]
        end

        after = termios_of(slave.fd)
        assert after.c_lflag.bits_set?(LibC::ICANON)
        assert after.c_lflag.bits_set?(LibC::ECHO)
      end
    end

    it "restores the terminal when the block raises" do
      with_pty do |_master, slave|
        assert_raises(AgeSh::Error) do
          AgeSh::Client::Terminal.raw(fd: slave.fd) { raise AgeSh::Error.new("boom") }
        end

        after = termios_of(slave.fd)
        assert after.c_lflag.bits_set?(LibC::ICANON)
      end
    end

    it "discards input typed while in raw mode instead of handing it to the shell" do
      with_pty do |master, slave|
        AgeSh::Client::Terminal.raw(fd: slave.fd) do
          # Queued on the slave's input side and never read while raw, which is
          # what typing ahead of the exit looks like.
          master.write("rm -rf /\n".to_slice)
          master.flush
          sleep 10.milliseconds
        end

        slave.read_timeout = 100.milliseconds
        leftover = begin
          buf = Bytes.new(16)
          String.new(buf[0, slave.read(buf)])
        rescue IO::TimeoutError
          ""
        end
        assert_equal "", leftover
      end
    end

    it "refuses a non-terminal file descriptor without touching the traps" do
      read_end, write_end = IO.pipe
      begin
        assert_raises(AgeSh::Error) do
          AgeSh::Client::Terminal.raw(fd: read_end.fd) { raise "must not yield" }
        end
        # Nothing saved, so a later restore is still a no-op.
        AgeSh::Client::Terminal.restore
      ensure
        read_end.close rescue nil
        write_end.close rescue nil
      end
    end
  end

  describe ".term_type" do
    it "passes a plain terminal name through" do
      with_term("screen-256color") do
        assert_equal "screen-256color", AgeSh::Client::Terminal.term_type
      end
    end

    it "falls back to the default when $TERM is unset" do
      with_term(nil) do
        assert_equal "xterm-256color", AgeSh::Client::Terminal.term_type
      end
    end

    it "falls back when $TERM is empty, a path, oversized or not a plain name" do
      ["", "/tmp/x", "../x", "a b", "x\n", "a" * 65].each do |term|
        with_term(term) do
          assert_equal "xterm-256color", AgeSh::Client::Terminal.term_type, "TERM=#{term.inspect}"
        end
      end
    end

    it "falls back when $TERM is not valid UTF-8" do
      with_term(String.new(Bytes[0x78_u8, 0xff_u8])) do
        assert_equal "xterm-256color", AgeSh::Client::Terminal.term_type
      end
    end
  end
end
