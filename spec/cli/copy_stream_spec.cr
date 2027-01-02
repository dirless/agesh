require "../support/minitest_helper"
require "../../src/cli/copy.cr"

# The IO a direct copy runs the rsync core over: data records in, data records
# out, and a clean end only at a record boundary.

private def stream_transport_pair
  key = Random::Secure.random_bytes(32)
  {AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Client),
   AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Server)}
end

# The wire bytes of one framed record from the server side.
private def stream_frame(server : AgeSh::Transport::Session, tag : UInt8, payload : Bytes) : Bytes
  io = IO::Memory.new
  AgeSh::Framer.write_frame(io, server.send_frame(tag, payload))
  io.to_slice
end

# Reads everything the stream returns until it ends.
private def stream_read_all(stream : IO) : Bytes
  out = IO::Memory.new
  buffer = Bytes.new(7)
  while (count = stream.read(buffer)) > 0
    out.write(buffer[0, count])
  end
  out.to_slice.dup
end

# Every record the client wrote to `sink`, decrypted with the server's session.
private def stream_records_written(server : AgeSh::Transport::Session, sink : IO::Memory) : Array({UInt8, Bytes})
  source = IO::Memory.new(sink.to_slice.dup)
  reader = AgeSh::RecordReader.new(server, source)
  dst = Bytes.new(AgeSh::Constants::MAX_RECORD_SIZE)
  records = [] of {UInt8, Bytes}
  while record = reader.next(dst)
    records << {record[0], record[1].dup}
  end
  records
end

# An IO whose reads never return a byte: a far end that stays alive and sends
# nothing, the case TCP keepalive cannot cut off.
private class SilentIO < IO
  def initialize
    @never = Channel(Nil).new
  end

  def read(slice : Bytes) : Int32
    @never.receive
    slice.size
  end

  def write(slice : Bytes) : Nil
    raise IO::Error.new("the silent peer writes nothing")
  end

  def flush : Nil
  end
end

# Exposes the stream's buffers and records every payload chunk it zeroizes, so
# the spec can see the wipes land on the buffers that held session plaintext.
private class SessionStreamView < AgeSh::CopyCLI::SessionStream
  getter zeroed = [] of Bytes

  def zeroize_chunk(chunk : Bytes) : Nil
    @zeroed << chunk
    super
  end

  def in_buffer : Bytes
    @in_buffer
  end

  def out : Bytes
    @out
  end
end

describe AgeSh::CopyCLI::SessionStream do
  it "returns the data the peer sent, in order, and then ends cleanly" do
    client, server = stream_transport_pair
    wire = IO::Memory.new
    wire.write(stream_frame(server, AgeSh::Constants::TAG_DATA, "abc".to_slice))
    wire.write(stream_frame(server, AgeSh::Constants::TAG_DATA, "defgh".to_slice))
    wire.rewind

    stream = AgeSh::CopyCLI::SessionStream.new(AgeSh::CopyCLI::TunnelReader.new(client, wire), AgeSh::Client::Writer.new(client, IO::Memory.new))
    assert_equal "abcdefgh", String.new(stream_read_all(stream))
    assert_equal 0, stream.read(Bytes.new(4))
    assert stream.received_data?
  end

  it "keeps the remote command's status out of the data and reports it after the end" do
    client, server = stream_transport_pair
    wire = IO::Memory.new
    wire.write(stream_frame(server, AgeSh::Constants::TAG_DATA, "payload".to_slice))
    wire.write(stream_frame(server, AgeSh::Constants::TAG_EXIT_CODE, Bytes[3]))
    wire.rewind

    reader = AgeSh::CopyCLI::TunnelReader.new(client, wire)
    stream = AgeSh::CopyCLI::SessionStream.new(reader, AgeSh::Client::Writer.new(client, IO::Memory.new))
    assert_equal "payload", String.new(stream_read_all(stream))
    assert stream.drain(1.second)

    assert reader.exit_code_reported?
    assert_equal 3, reader.exit_code
  end

  it "reports no exit status when the stream ends without one" do
    client, server = stream_transport_pair
    wire = IO::Memory.new
    wire.write(stream_frame(server, AgeSh::Constants::TAG_DATA, "half".to_slice))
    wire.rewind

    reader = AgeSh::CopyCLI::TunnelReader.new(client, wire)
    stream = AgeSh::CopyCLI::SessionStream.new(reader, AgeSh::Client::Writer.new(client, IO::Memory.new))
    assert_equal "half", String.new(stream_read_all(stream))
    refute reader.exit_code_reported?
  end

  it "fails the read, not a clean end, when the stream breaks off mid-record" do
    client, server = stream_transport_pair
    whole = stream_frame(server, AgeSh::Constants::TAG_DATA, "0123456789".to_slice)
    wire = IO::Memory.new(whole[0, whole.size - 4])

    stream = AgeSh::CopyCLI::SessionStream.new(AgeSh::CopyCLI::TunnelReader.new(client, wire), AgeSh::Client::Writer.new(client, IO::Memory.new))
    assert_raises(IO::Error) { stream_read_all(stream) }
  end

  it "fails the read when the stream ends inside a frame header" do
    client, _server = stream_transport_pair
    stream = AgeSh::CopyCLI::SessionStream.new(
      AgeSh::CopyCLI::TunnelReader.new(client, IO::Memory.new(Bytes[0, 0])),
      AgeSh::Client::Writer.new(client, IO::Memory.new))
    assert_raises(IO::Error) { stream_read_all(stream) }
  end

  it "sends what is written as data records, gathered into full records" do
    client, server = stream_transport_pair
    sink = IO::Memory.new
    writer = AgeSh::Client::Writer.new(client, sink)
    stream = AgeSh::CopyCLI::SessionStream.new(
      AgeSh::CopyCLI::TunnelReader.new(client, IO::Memory.new), writer)

    1000.times { stream.write(Bytes.new(10, 0x61_u8)) }
    stream.flush
    records = stream_records_written(server, sink)

    assert_equal 1, records.size
    assert_equal AgeSh::Constants::TAG_DATA, records[0][0]
    assert_equal 10_000, records[0][1].size
  end

  it "splits one large write into records of at most one payload" do
    client, server = stream_transport_pair
    sink = IO::Memory.new
    stream = AgeSh::CopyCLI::SessionStream.new(
      AgeSh::CopyCLI::TunnelReader.new(client, IO::Memory.new), AgeSh::Client::Writer.new(client, sink))

    data = Random::Secure.random_bytes(AgeSh::CopyCLI::SessionStream::WRITE_CHUNK * 2 + 5)
    stream.write(data)
    stream.close
    records = stream_records_written(server, sink).select { |tag, _| tag == AgeSh::Constants::TAG_DATA }

    assert_equal 3, records.size
    assert_equal data, records.map { |_, payload| payload }.reduce(Bytes.empty) { |acc, part| acc + part }
  end

  it "ends the session once, after what was written, and refuses later writes" do
    client, server = stream_transport_pair
    sink = IO::Memory.new
    stream = AgeSh::CopyCLI::SessionStream.new(
      AgeSh::CopyCLI::TunnelReader.new(client, IO::Memory.new), AgeSh::Client::Writer.new(client, sink))

    stream.write("last".to_slice)
    stream.close
    stream.close
    assert stream.ended?
    assert_raises(IO::Error) { stream.write("late".to_slice) }

    records = stream_records_written(server, sink)
    assert_equal [AgeSh::Constants::TAG_DATA, AgeSh::Constants::TAG_SESSION_END], records.map(&.[0])
    assert_equal "last", String.new(records[0][1])
  end

  it "sends nothing after the session end, not even rekey records" do
    client, server = stream_transport_pair
    sink = IO::Memory.new
    writer = AgeSh::Client::Writer.new(client, sink)
    stream = AgeSh::CopyCLI::SessionStream.new(AgeSh::CopyCLI::TunnelReader.new(client, IO::Memory.new), writer)
    stream.close

    # A rekey record after the end is dropped, never written.
    writer.send_rekey(AgeSh::Constants::TAG_REKEY_REQUEST, Bytes.new(4)) { }
    records = stream_records_written(server, sink)
    assert_equal [AgeSh::Constants::TAG_SESSION_END], records.map(&.[0])
  end

  it "gives up on a far end that stays alive but never ends the stream" do
    client, _server = stream_transport_pair
    stream = AgeSh::CopyCLI::SessionStream.new(
      AgeSh::CopyCLI::TunnelReader.new(client, SilentIO.new),
      AgeSh::Client::Writer.new(client, IO::Memory.new))

    refute stream.drain(100.milliseconds)
  end

  it "zeroizes the payloads it read and the record buffer once the stream ends" do
    client, server = stream_transport_pair
    wire = IO::Memory.new
    wire.write(stream_frame(server, AgeSh::Constants::TAG_DATA, "secret".to_slice))
    wire.rewind

    view = SessionStreamView.new(AgeSh::CopyCLI::TunnelReader.new(client, wire),
      AgeSh::Client::Writer.new(client, IO::Memory.new))
    assert_equal "secret", String.new(stream_read_all(view))

    refute view.zeroed.empty?, "the consumed payload must go through the wipe"
    assert view.zeroed.all?(&.all?(&.zero?)),
      "consumed payloads must not outlive the read"
    assert view.in_buffer.all?(&.zero?), "the record buffer must not outlive the reader"
  end

  it "zeroizes the payloads a drain discards" do
    client, server = stream_transport_pair
    wire = IO::Memory.new
    wire.write(stream_frame(server, AgeSh::Constants::TAG_DATA, "first".to_slice))
    wire.write(stream_frame(server, AgeSh::Constants::TAG_DATA, "second".to_slice))
    wire.rewind

    view = SessionStreamView.new(AgeSh::CopyCLI::TunnelReader.new(client, wire),
      AgeSh::Client::Writer.new(client, IO::Memory.new))
    assert view.drain(1.second)

    assert_equal 2, view.zeroed.size
    assert view.zeroed.all?(&.all?(&.zero?)),
      "discarded payloads must not outlive the drain"
    assert view.in_buffer.all?(&.zero?), "the record buffer must not outlive the reader"
  end

  it "zeroizes the gather buffer when the session ends" do
    client, _server = stream_transport_pair
    view = SessionStreamView.new(AgeSh::CopyCLI::TunnelReader.new(client, IO::Memory.new),
      AgeSh::Client::Writer.new(client, IO::Memory.new))

    view.write("secret".to_slice)
    refute view.out.all?(&.zero?), "the spec must start from a buffer that holds data"

    view.close

    assert view.out.all?(&.zero?), "the gather buffer must not outlive the session"
  end
end

describe AgeSh::CopyCLI::TunnelReader do
  it "logs a flood of unknown tags once, not once per record" do
    client, server = stream_transport_pair
    wire = IO::Memory.new
    wire.write(stream_frame(server, 0x7F_u8, Bytes.empty))
    wire.write(stream_frame(server, 0x7E_u8, Bytes.empty))
    wire.write(stream_frame(server, AgeSh::Constants::TAG_EXIT_CODE, Bytes[0]))
    wire.rewind

    log = IO::Memory.new
    previous = AgeSh::Logger.io
    AgeSh::Logger.io = log
    begin
      reader = AgeSh::CopyCLI::TunnelReader.new(client, wire)
      dst = Bytes.new(AgeSh::Constants::MAX_RECORD_SIZE)
      while reader.next_payload(dst)
      end
    ensure
      AgeSh::Logger.io = previous
    end

    warnings = log.to_s.lines.select(&.includes?("Unknown data channel tag"))
    assert_equal 1, warnings.size
    assert_includes warnings.first, "127"
  end
end

describe AgeSh::CopyCLI::CopyProgress do
  it "redraws one line while a single file is still moving" do
    client, _server = stream_transport_pair
    stream = AgeSh::CopyCLI::SessionStream.new(AgeSh::CopyCLI::TunnelReader.new(client, IO::Memory.new),
      AgeSh::Client::Writer.new(client, IO::Memory.new))
    shown = IO::Memory.new
    progress = AgeSh::CopyCLI::CopyProgress.new(shown, stream, Time::Span.zero)

    stream.write(Bytes.new(AgeSh::CopyCLI::SessionStream::WRITE_CHUNK))
    stream.write(Bytes.new(AgeSh::CopyCLI::SessionStream::WRITE_CHUNK))
    assert_equal 2, shown.to_s.count('\r')
    assert_includes shown.to_s, "xfr#0"

    progress.update(9_i64, 9_i64, true, 0_i64, 1_i64)
    progress.finish
    progress.finish
    assert_includes shown.to_s, "(xfr#1, to-chk=0/1)"
    assert_equal 1, shown.to_s.count('\n')
    assert shown.to_s.ends_with?('\n')
  end
end
