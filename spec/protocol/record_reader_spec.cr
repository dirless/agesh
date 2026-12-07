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

# A stream holding nothing but a 4-byte big-endian length header.
private def header_only(length : UInt32) : IO::Memory
  io = IO::Memory.new
  header = Bytes.new(AgeSh::Framer::FRAME_HEADER_SIZE)
  IO::ByteFormat::BigEndian.encode(length, header)
  io.write(header)
  io.rewind
  io
end

# The error one parser call raised, or nil when it returned normally. Any
# exception that is not an AgeSh::Error escapes on purpose: the corpus below
# exists to catch exactly those, and minitest reports the class and backtrace.
private def parse_error(&) : AgeSh::Error?
  yield
  nil
rescue ex : AgeSh::Error
  ex
end

# Lengths that a hostile peer can put in a header. The point is that every one
# of them is rejected (or accepted) as an AgeSh::Error, never as an
# OverflowError, ArgumentError or IndexError escaping the parser.
private def hostile_lengths : Array(UInt32)
  limit = AgeSh::Constants::MAX_RECORD_SIZE
  [
    0_u32,
    0xFFFFFFFF_u32,
    0x80000000_u32,
    0x7FFFFFFF_u32,
    (limit - 1).to_u32,
    limit.to_u32,
    (limit + 1).to_u32,
  ]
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

  # A hostile length of FF FF FF FF used to raise OverflowError from the Int32
  # cast before the size check could turn it into the one-line error the client
  # prints, which is an unhandled exception on a pre-auth network path.
  it "rejects an out-of-range length as an error, not an OverflowError" do
    _sender, receiver = transport_pair

    {0xFFFFFFFF_u32, 0x80000000_u32, 0x7FFFFFFF_u32}.each do |length|
      io = header_only(length)
      assert_raises_message(AgeSh::Error, /Frame too large: #{length}/) do
        AgeSh::RecordReader.new(receiver, io).next(record_dst)
      end
    end
  end

  it "accepts a length of exactly MAX_RECORD_SIZE and reports a truncated body" do
    _sender, receiver = transport_pair
    limit = AgeSh::Constants::MAX_RECORD_SIZE

    io = header_only(limit.to_u32)
    assert_raises_message(AgeSh::Error, /Truncated frame: 0 of #{limit}/) do
      AgeSh::RecordReader.new(receiver, io).next(record_dst)
    end
  end

  it "rejects MAX_RECORD_SIZE + 1 before reading a body" do
    _sender, receiver = transport_pair
    limit = AgeSh::Constants::MAX_RECORD_SIZE

    io = header_only((limit + 1).to_u32)
    assert_raises_message(AgeSh::Error, /Frame too large/) do
      AgeSh::RecordReader.new(receiver, io).next(record_dst)
    end
  end

  # Table-driven corpus: whatever a peer sends, the parser may only raise
  # AgeSh::Error, return a record, or report a clean EOF. Anything else (an
  # OverflowError, ArgumentError or IndexError from a bounds bug) is a crash a
  # caller cannot handle.
  it "raises nothing but AgeSh::Error for a corpus of hostile headers" do
    _sender, receiver = transport_pair

    hostile_lengths.each do |length|
      error = parse_error do
        AgeSh::RecordReader.new(receiver, header_only(length)).next(record_dst)
      end

      # A header with no payload behind it is always an Error, never a record.
      refute_nil error, "length #{length} with no body must be rejected"
    end

    (0..3).each do |size|
      error = parse_error do
        AgeSh::RecordReader.new(receiver, IO::Memory.new(Bytes.new(size))).next(record_dst)
      end

      # Only a zero-byte stream is a clean EOF; 1 to 3 bytes is truncation.
      if size == 0
        assert_nil error
      else
        assert_includes error.try(&.message).to_s, "Truncated frame header"
      end
    end
  end

  it "passes every tag byte through, including the ends of the range" do
    [0x00_u8, 0x01_u8, 0xFF_u8].each do |tag|
      sender, receiver = transport_pair
      io = IO::Memory.new
      AgeSh::Framer.write_frame(io, sender.send_frame(tag, "x".to_slice))
      io.rewind

      record = AgeSh::RecordReader.new(receiver, io).next(record_dst) || raise "expected a record"
      assert_equal tag, record[0]
      assert_equal "x", String.new(record[1])
    end
  end
end
