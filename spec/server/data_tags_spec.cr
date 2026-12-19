require "../support/minitest_helper"

# The data-channel tag mapping for a PTY session. Driving it directly is the
# only way to see it: through Connection it is buried behind a socket, a
# decrypting reader and a forked child.
describe AgeSh::Server::DataTags do
  # Counts the resize payloads the mapping hands over, so "called once with the
  # payload" is checkable without a PTY.
  private def resize_recorder : {Proc(Bytes, Nil), Array(Bytes)}
    seen = [] of Bytes
    recorder = ->(bytes : Bytes) do
      seen << bytes
      nil
    end
    {recorder, seen}
  end

  it "writes a data payload to the sink" do
    sink = IO::Memory.new
    recorder, seen = resize_recorder

    result = AgeSh::Server::DataTags.dispatch(
      AgeSh::Constants::TAG_DATA, "keystrokes".to_slice, sink, recorder)

    assert result
    assert_equal "keystrokes", sink.to_s
    assert_empty seen
  end

  it "hands a resize payload to the resize proc without touching the sink" do
    sink = IO::Memory.new
    recorder, seen = resize_recorder
    payload = "12345678".to_slice

    result = AgeSh::Server::DataTags.dispatch(
      AgeSh::Constants::TAG_WINDOW_RESIZE, payload, sink, recorder)

    assert result
    assert_equal [payload], seen
    assert_equal "", sink.to_s
  end

  it "ends the session on a session-end tag" do
    sink = IO::Memory.new
    recorder, seen = resize_recorder

    result = AgeSh::Server::DataTags.dispatch(
      AgeSh::Constants::TAG_SESSION_END, Bytes.empty, sink, recorder)

    refute result
    assert_equal "", sink.to_s
    assert_empty seen
  end

  it "ignores an unknown tag: no write, no resize, session stays up" do
    sink = IO::Memory.new
    recorder, seen = resize_recorder

    result = AgeSh::Server::DataTags.dispatch(0x7F_u8, "ignored".to_slice, sink, recorder)

    assert result
    assert_equal "", sink.to_s
    assert_empty seen
  end

  it "ignores chaff without a log line and without ending the session" do
    sink = IO::Memory.new
    recorder, seen = resize_recorder
    log = IO::Memory.new
    previous = AgeSh::Logger.io
    AgeSh::Logger.io = log
    begin
      1000.times do
        assert AgeSh::Server::DataTags.dispatch(AgeSh::Constants::TAG_CHAFF, Bytes.empty, sink, recorder)
      end
    ensure
      AgeSh::Logger.io = previous
    end

    assert_equal "", sink.to_s
    assert_empty seen
    assert_equal "", log.to_s
  end

  it "logs a flood of unknown tags once, not once per record" do
    log = IO::Memory.new
    previous = AgeSh::Logger.io
    AgeSh::Logger.io = log
    throttle = AgeSh::Server::LogThrottle.new(60.seconds)
    begin
      1000.times { AgeSh::Server::DataTags.warn_unknown(0x7F_u8, throttle) }
    ensure
      AgeSh::Logger.io = previous
    end

    assert_equal 1, log.to_s.lines.size
  end
end
