require "../support/minitest_helper"

# A client/server transport pair whose client side can talk to the server side.
private def transport_pair
  key = Random::Secure.random_bytes(32)
  {AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Client),
   AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Server)}
end

private def record_dst
  Bytes.new(AgeSh::Constants::MAX_RECORD_SIZE)
end

describe AgeSh::RecordReader do
  it "reads framed records into the caller's buffer, in order" do
    sender, receiver = transport_pair
    io = IO::Memory.new
    AgeSh::Framer.write_frame(io, sender.send_frame(AgeSh::Constants::TAG_DATA, "one".to_slice))
    AgeSh::Framer.write_frame(io, sender.send_frame(AgeSh::Constants::TAG_STDERR, "two".to_slice))
    io.rewind

    reader = AgeSh::RecordReader.new(receiver, io)
    dst = record_dst

    first = reader.next(dst) || raise "expected a record"
    assert_equal AgeSh::Constants::TAG_DATA, first[0]
    assert_equal "one", String.new(first[1])

    second = reader.next(dst) || raise "expected a second record"
    assert_equal AgeSh::Constants::TAG_STDERR, second[0]
    assert_equal "two", String.new(second[1])

    assert_nil reader.next(dst)
  end

  it "returns nil only for a clean EOF" do
    _sender, receiver = transport_pair

    assert_nil AgeSh::RecordReader.new(receiver, IO::Memory.new).next(record_dst)
  end

  it "raises on a truncated frame header" do
    _sender, receiver = transport_pair
    io = IO::Memory.new(Bytes[0x00, 0x00])

    assert_raises_message(AgeSh::Error, /Truncated frame header/) do
      AgeSh::RecordReader.new(receiver, io).next(record_dst)
    end
  end

  it "raises on a truncated frame body" do
    _sender, receiver = transport_pair
    io = IO::Memory.new
    header = Bytes.new(AgeSh::Framer::FRAME_HEADER_SIZE)
    IO::ByteFormat::BigEndian.encode(5_u32, header)
    io.write(header)
    io.write(Bytes[0x01, 0x02])
    io.rewind

    assert_raises_message(AgeSh::Error, /Truncated frame/) do
      AgeSh::RecordReader.new(receiver, io).next(record_dst)
    end
  end

  it "raises on a zero length frame" do
    _sender, receiver = transport_pair
    io = IO::Memory.new(Bytes.new(AgeSh::Framer::FRAME_HEADER_SIZE))

    assert_raises_message(AgeSh::Error, /length: 0/) do
      AgeSh::RecordReader.new(receiver, io).next(record_dst)
    end
  end

  it "raises for a frame larger than MAX_RECORD_SIZE" do
    _sender, receiver = transport_pair
    io = IO::Memory.new
    header = Bytes.new(AgeSh::Framer::FRAME_HEADER_SIZE)
    IO::ByteFormat::BigEndian.encode((AgeSh::Constants::MAX_RECORD_SIZE + 1).to_u32, header)
    io.write(header)
    io.rewind

    assert_raises_message(AgeSh::Error, /Frame too large/) do
      AgeSh::RecordReader.new(receiver, io).next(record_dst)
    end
  end

  it "decrypts into the caller's buffer so a record allocates nothing" do
    sender, receiver = transport_pair
    io = IO::Memory.new
    AgeSh::Framer.write_frame(io, sender.send_frame(AgeSh::Constants::TAG_DATA, "payload".to_slice))
    io.rewind

    dst = record_dst
    record = AgeSh::RecordReader.new(receiver, io).next(dst) || raise "expected a record"
    payload = record[1]

    assert_equal dst.to_unsafe + 1, payload.to_unsafe
    assert_equal "payload".bytesize, payload.size
  end
end
