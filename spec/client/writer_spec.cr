require "../support/minitest_helper"

# A client/server transport pair: the writer seals with the client session and
# the reader opens with the server one, exactly as the two ends of a proxy do.
private def writer_transports
  key = Random::Secure.random_bytes(32)
  {
    AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Client),
    AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Server),
  }
end

private def writer_dst
  Bytes.new(AgeSh::Constants::MAX_RECORD_SIZE)
end

describe AgeSh::Client::Writer do
  it "writes a framed record the peer's reader decrypts" do
    client, server = writer_transports
    io = IO::Memory.new
    writer = AgeSh::Client::Writer.new(client, io)

    writer.send_frame(AgeSh::Constants::TAG_DATA, "hello world".to_slice)

    io.rewind
    reader = AgeSh::RecordReader.new(server, io)
    record = reader.next(writer_dst) || flunk "expected one record"
    tag, payload = record

    assert_equal AgeSh::Constants::TAG_DATA, tag
    assert_equal "hello world", String.new(payload)
    # One send is one record: nothing is left behind in the stream.
    assert_nil reader.next(writer_dst)
  end

  it "keeps the records in the order they were sent" do
    client, server = writer_transports
    io = IO::Memory.new
    writer = AgeSh::Client::Writer.new(client, io)

    %w[first second third].each do |payload|
      writer.send_frame(AgeSh::Constants::TAG_DATA, payload.to_slice)
    end

    io.rewind
    reader = AgeSh::RecordReader.new(server, io)
    seen = [] of String
    3.times do
      # A record encrypted under the wrong nonce counter would fail to decrypt
      # here, so reading them in order is the check that sends were serialised.
      record = reader.next(writer_dst) || flunk "expected another record"
      _tag, payload = record
      seen << String.new(payload)
    end

    assert_equal ["first", "second", "third"], seen
  end

  it "seals a prefaced buffer without copying the tag out of it" do
    client, server = writer_transports
    io = IO::Memory.new
    writer = AgeSh::Client::Writer.new(client, io)

    framed = Bytes.new(1 + "bulk payload".bytesize)
    framed[0] = AgeSh::Constants::TAG_STDERR
    "bulk payload".to_slice.copy_to(framed[1, "bulk payload".bytesize])
    writer.send_prefaced(framed)

    io.rewind
    reader = AgeSh::RecordReader.new(server, io)
    record = reader.next(writer_dst) || flunk "expected one record"
    tag, payload = record

    assert_equal AgeSh::Constants::TAG_STDERR, tag
    assert_equal "bulk payload", String.new(payload)
  end

  it "pads command session records, so the session end and a short tail hide their size" do
    client, server = writer_transports
    io = IO::Memory.new
    writer = AgeSh::Client::Writer.new(client, io)

    tail = Bytes.new(1 + 5000, 'x'.ord.to_u8)
    tail[0] = AgeSh::Constants::TAG_DATA
    writer.send_bulk(tail)
    writer.send_session_end

    io.rewind
    sizes = [] of Int32
    reader = AgeSh::RecordReader.new(server, IO::Memory.new(io.to_slice))
    while record = reader.next(writer_dst)
      sizes << record[1].size
    end
    assert_equal [5000, 0], sizes

    wire = io.to_slice
    first = IO::ByteFormat::BigEndian.decode(UInt32, wire[0, 4]).to_i
    assert_equal 8196 + AgeSh::Transport::TAG_SIZE, first
    second = IO::ByteFormat::BigEndian.decode(UInt32, wire[4 + first, 4]).to_i
    assert_equal 128 + AgeSh::Transport::TAG_SIZE, second
  end

  it "leaves a full bulk record unpadded" do
    client, _server = writer_transports
    io = IO::Memory.new
    writer = AgeSh::Client::Writer.new(client, io)

    full = Bytes.new(1 + AgeSh::Constants::MAX_PAYLOAD_SIZE, 1_u8)
    full[0] = AgeSh::Constants::TAG_DATA
    writer.send_bulk(full)

    assert_equal AgeSh::Framer::FRAME_HEADER_SIZE + AgeSh::Constants::MAX_RECORD_SIZE, io.size
  end

  it "sends no rekey record and switches no key after the session end" do
    client, server = writer_transports
    io = IO::Memory.new
    writer = AgeSh::Client::Writer.new(client, io)
    switched = 0

    writer.send_rekey(AgeSh::Constants::TAG_REKEY_REQUEST, Bytes.empty) { switched += 1 }
    assert_equal 1, switched
    before = io.size
    assert before > 0

    writer.send_session_end
    ended = io.size
    assert ended > before
    writer.send_rekey(AgeSh::Constants::TAG_REKEY_DONE, Bytes.empty) { switched += 1 }
    assert_equal ended, io.size
    assert_equal 1, switched

    # The shell proxy ends its session through the pacer, with a padded record.
    io = IO::Memory.new
    writer = AgeSh::Client::Writer.new(server, io)
    writer.send_padded(AgeSh::Constants::TAG_SESSION_END, Bytes.empty)
    ended = io.size
    writer.send_rekey(AgeSh::Constants::TAG_REKEY_DONE, Bytes.empty) { switched += 1 }
    assert_equal ended, io.size
    assert_equal 1, switched
  end

  it "drops every send path once the session end has gone out" do
    client, _server = writer_transports
    io = IO::Memory.new
    writer = AgeSh::Client::Writer.new(client, io)

    writer.send_session_end
    ended = io.size
    assert ended > 0

    framed = Bytes.new(1 + 4)
    framed[0] = AgeSh::Constants::TAG_DATA
    switched = 0
    writer.send_frame(AgeSh::Constants::TAG_DATA, "trailing".to_slice)
    writer.send_padded(AgeSh::Constants::TAG_DATA, Bytes.empty)
    writer.send_exec(AgeSh::Constants::TAG_DATA, Bytes.empty)
    writer.send_prefaced(framed)
    writer.send_bulk(framed)
    writer.send_rekey(AgeSh::Constants::TAG_REKEY_DONE, Bytes.empty) { switched += 1 }

    assert_equal ended, io.size
    assert_equal 0, switched
  end

  it "drops every send path once a padded session end has gone out" do
    client, _server = writer_transports
    io = IO::Memory.new
    writer = AgeSh::Client::Writer.new(client, io)

    writer.send_padded(AgeSh::Constants::TAG_SESSION_END, Bytes.empty)
    ended = io.size
    assert ended > 0

    framed = Bytes.new(1 + 4)
    framed[0] = AgeSh::Constants::TAG_DATA
    switched = 0
    writer.send_frame(AgeSh::Constants::TAG_DATA, "trailing".to_slice)
    writer.send_padded(AgeSh::Constants::TAG_DATA, Bytes.empty)
    writer.send_exec(AgeSh::Constants::TAG_DATA, Bytes.empty)
    writer.send_prefaced(framed)
    writer.send_bulk(framed)
    writer.send_rekey(AgeSh::Constants::TAG_REKEY_DONE, Bytes.empty) { switched += 1 }

    assert_equal ended, io.size
    assert_equal 0, switched
  end

  it "ends the session with an empty session-end record" do
    client, server = writer_transports
    io = IO::Memory.new
    writer = AgeSh::Client::Writer.new(client, io)

    writer.send_session_end

    io.rewind
    reader = AgeSh::RecordReader.new(server, io)
    record = reader.next(writer_dst) || flunk "expected a session-end record"
    tag, payload = record

    assert_equal AgeSh::Constants::TAG_SESSION_END, tag
    assert_equal 0, payload.size
  end

  it "swallows a session end that the dead socket cannot take" do
    client, _server = writer_transports
    io = IO::Memory.new
    writer = AgeSh::Client::Writer.new(client, io)

    # Best effort: a peer that already hung up must not turn the end of the
    # session into an error.
    io.close
    writer.send_session_end
  end

  it "raises for a payload that does not fit a record and keeps writing afterwards" do
    client, server = writer_transports
    io = IO::Memory.new
    writer = AgeSh::Client::Writer.new(client, io)

    assert_raises(AgeSh::Error) do
      writer.send_frame(AgeSh::Constants::TAG_DATA, Bytes.new(AgeSh::Constants::MAX_PAYLOAD_SIZE + 1))
    end

    # The failed send must leave the writer's mutex and the transport's counter
    # usable, or the session would be broken by one oversized payload.
    writer.send_frame(AgeSh::Constants::TAG_DATA, "still usable".to_slice)

    io.rewind
    reader = AgeSh::RecordReader.new(server, io)
    record = reader.next(writer_dst) || flunk "expected one record"
    _tag, payload = record
    assert_equal "still usable", String.new(payload)
  end

  it "serialises writes from several fibers into intact records" do
    client, server = writer_transports
    io = IO::Memory.new
    writer = AgeSh::Client::Writer.new(client, io)
    sent = Channel(Nil).new(8)

    8.times do |index|
      payload = "fiber-#{index}"
      spawn do
        writer.send_frame(AgeSh::Constants::TAG_DATA, payload.to_slice)
        sent.send(nil)
      end
    end
    8.times { sent.receive }

    io.rewind
    reader = AgeSh::RecordReader.new(server, io)
    seen = [] of String
    8.times do
      # Two fibers encrypting at once would interleave records and break every
      # one after them, so all eight have to decrypt.
      record = reader.next(writer_dst) || flunk "expected another record"
      _tag, payload = record
      seen << String.new(payload)
    end

    assert_equal 8, seen.size
    assert_equal (0...8).map { |index| "fiber-#{index}" }.sort!, seen.sort
  end
end
