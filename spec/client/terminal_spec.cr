require "../support/minitest_helper"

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
  end
end
