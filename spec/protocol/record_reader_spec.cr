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

# Reads one record from a sealed plaintext that the sender lays out itself, so
# that a malformed padded record can be made. Returns the reader's result or
# raises what it raises.
private def read_raw(plaintext : Bytes)
  sender, receiver = transport_pair
  io = IO::Memory.new
  AgeSh::Framer.write_frame(io, sender.send_prefaced(plaintext))
  io.rewind
  AgeSh::RecordReader.new(receiver, io).next(record_dst)
end

# A padded record's plaintext: [04][len][tag][payload][pad], `size` bytes.
private def padded_plaintext(size : Int32, length : Int32, inner : UInt8, fill : UInt8 = 0_u8) : Bytes
  plain = Bytes.new(size, 0_u8)
  plain[0] = AgeSh::Constants::TAG_PADDED
  IO::ByteFormat::BigEndian.encode(length.to_u16, plain[1, 2])
  plain[3] = inner
  plain[4, size - 4].fill(fill) if size > 4
  plain
end

private def tag_data : UInt8
  AgeSh::Constants::TAG_DATA
end

describe "Padded records" do
  it "unwraps in the reader, so a caller sees the inner tag and payload" do
    sender, receiver = transport_pair
    io = IO::Memory.new
    AgeSh::Framer.write_frame(io, sender.send_padded(tag_data, "hello".to_slice))
    AgeSh::Framer.write_frame(io, sender.send_padded(AgeSh::Constants::TAG_EXIT_CODE, Bytes[7_u8]))
    AgeSh::Framer.write_frame(io, sender.send_padded(AgeSh::Constants::TAG_CHAFF, Bytes.empty))
    io.rewind
    reader = AgeSh::RecordReader.new(receiver, io)

    assert_equal({tag_data, "hello".to_slice}, reader.next(record_dst))
    assert_equal({AgeSh::Constants::TAG_EXIT_CODE, Bytes[7_u8]}, reader.next(record_dst))
    assert_equal({AgeSh::Constants::TAG_CHAFF, Bytes.empty}, reader.next(record_dst))
    assert_nil reader.next(record_dst)
  end

  it "makes a 1 byte and a 20 byte payload the same size on the wire" do
    sender, _ = transport_pair
    one = sender.send_padded(tag_data, Bytes.new(1, 65_u8)).size
    twenty = sender.send_padded(tag_data, Bytes.new(20, 65_u8)).size

    assert_equal one, twenty
    assert_equal AgeSh::Framer::FRAME_HEADER_SIZE + 128 + AgeSh::Transport::TAG_SIZE, one
  end

  it "picks the smallest bucket that holds the payload" do
    sender, _ = transport_pair
    {0 => 128, 124 => 128, 125 => 256, 252 => 256, 253 => 512, 1020 => 1024, 1021 => 2048, 4092 => 4096}.each do |size, bucket|
      frame = sender.send_padded(tag_data, Bytes.new(size, 1_u8))
      assert_equal AgeSh::Framer::FRAME_HEADER_SIZE + bucket + AgeSh::Transport::TAG_SIZE, frame.size, "payload of #{size}"
    end
  end

  it "leaves a payload that fits no bucket in the plain form" do
    sender, receiver = transport_pair
    payload = Bytes.new(4093, 9_u8)
    frame = sender.send_padded(tag_data, payload)

    assert_equal AgeSh::Framer::FRAME_HEADER_SIZE + 1 + payload.size + AgeSh::Transport::TAG_SIZE, frame.size
    tag, received = receiver.recv_record(frame[AgeSh::Framer::FRAME_HEADER_SIZE..].dup)
    assert_equal tag_data, tag
    assert_equal payload, received
  end

  # Command sessions: the larger buckets, and the sizes that fit none.
  it "pads a command session record to the smallest of the larger buckets" do
    sender, receiver = transport_pair
    max = AgeSh::Constants::MAX_PAYLOAD_SIZE
    sizes = {4093 => 4100, 4096 => 4100, 4097 => 8196, 8192 => 8196, 8193 => 12292, 32768 => 32772,
             32769 => 36868, 61440 => 61444, 61441 => max + 1, max - 3 => max + 1}
    sizes.each do |size, bucket|
      payload = Bytes.new(size, 7_u8)
      frame = sender.send_padded(tag_data, payload, AgeSh::Constants::EXEC_PAD_BUCKETS)
      assert_equal AgeSh::Framer::FRAME_HEADER_SIZE + bucket + AgeSh::Transport::TAG_SIZE, frame.size, "payload of #{size}"
      io = IO::Memory.new
      AgeSh::Framer.write_frame(io, frame)
      io.rewind
      assert_equal({tag_data, payload}, AgeSh::RecordReader.new(receiver, io).next(record_dst))
    end
  end

  it "keeps every size inside MAX_RECORD_SIZE and sends the last 3 sizes below a full record plain" do
    sender, receiver = transport_pair
    max = AgeSh::Constants::MAX_PAYLOAD_SIZE
    (max - 5..max).each do |size|
      payload = Bytes.new(size, 3_u8)
      frame = sender.send_padded(tag_data, payload, AgeSh::Constants::EXEC_PAD_BUCKETS)
      assert frame.size - AgeSh::Framer::FRAME_HEADER_SIZE <= AgeSh::Constants::MAX_RECORD_SIZE, "payload of #{size}"
      plain = size >= max - 2
      expected = plain ? 1 + size : AgeSh::Constants::MAX_PAYLOAD_SIZE + 1
      assert_equal AgeSh::Framer::FRAME_HEADER_SIZE + expected + AgeSh::Transport::TAG_SIZE, frame.size, "payload of #{size}"
      io = IO::Memory.new
      AgeSh::Framer.write_frame(io, frame)
      io.rewind
      assert_equal({tag_data, payload}, AgeSh::RecordReader.new(receiver, io).next(record_dst))
    end
  end

  it "pads a bulk record that fits a bucket and seals one that does not as it is" do
    sender, receiver = transport_pair
    {10, 4093, 40_000, AgeSh::Constants::MAX_PAYLOAD_SIZE - 4}.each do |size|
      framed = Bytes.new(1 + size, 5_u8)
      framed[0] = tag_data
      frame = sender.send_bulk(framed)
      assert_equal AgeSh::Constants::EXEC_PAD_BUCKETS.find { |b| b >= size + 4 }, frame.size - AgeSh::Framer::FRAME_HEADER_SIZE - AgeSh::Transport::TAG_SIZE
      io = IO::Memory.new
      AgeSh::Framer.write_frame(io, frame)
      io.rewind
      assert_equal({tag_data, framed[1..]}, AgeSh::RecordReader.new(receiver, io).next(record_dst))
    end
    {AgeSh::Constants::MAX_PAYLOAD_SIZE - 2, AgeSh::Constants::MAX_PAYLOAD_SIZE}.each do |size|
      framed = Bytes.new(1 + size, 5_u8)
      framed[0] = tag_data
      frame = sender.send_bulk(framed)
      assert_equal 1 + size, frame.size - AgeSh::Framer::FRAME_HEADER_SIZE - AgeSh::Transport::TAG_SIZE
      assert_equal AgeSh::Constants::MAX_RECORD_SIZE, frame.size - AgeSh::Framer::FRAME_HEADER_SIZE if size == AgeSh::Constants::MAX_PAYLOAD_SIZE
      assert_equal({tag_data, framed[1..]}, receiver.recv_record(frame[AgeSh::Framer::FRAME_HEADER_SIZE..].dup))
    end
    assert_raises(AgeSh::Error) { sender.send_bulk(Bytes.new(AgeSh::Constants::MAX_PAYLOAD_SIZE + 2)) }
  end

  it "adds at most 4 KiB to a command session record, and nothing but the header to whole pages" do
    sender, _ = transport_pair
    max = AgeSh::Constants::MAX_PAYLOAD_SIZE
    overhead = AgeSh::Framer::FRAME_HEADER_SIZE + AgeSh::Transport::TAG_SIZE + AgeSh::Constants::PADDED_HEADER_SIZE
    (4096..max).step(509) do |size|
      added = sender.send_padded(tag_data, Bytes.new(size), AgeSh::Constants::EXEC_PAD_BUCKETS).size - size - overhead
      assert added < 4096, "payload of #{size} grew by #{added}"
    end
    (1..15).each do |pages|
      size = pages * 4096
      assert_equal size + overhead, sender.send_padded(tag_data, Bytes.new(size), AgeSh::Constants::EXEC_PAD_BUCKETS).size
    end
  end

  it "accepts every command bucket and exactly those" do
    AgeSh::Constants::EXEC_PAD_BUCKETS.each do |size|
      record = read_raw(padded_plaintext(size, 0, tag_data)) || raise "expected a record"
      assert_equal 0, record[1].size
    end
  end

  it "refuses to wrap a padded record in a padded record when sending" do
    sender, _ = transport_pair
    assert_raises(AgeSh::Error) { sender.send_padded(AgeSh::Constants::TAG_PADDED, Bytes.empty) }
  end

  it "accepts a well-formed record laid out by hand" do
    plain = padded_plaintext(128, 3, tag_data)
    plain[4, 3].copy_from("abc".to_slice)
    record = read_raw(plain) || raise "expected a record"
    assert_equal "abc", String.new(record[1])
  end

  it "rejects a size that is not a bucket" do
    [5, 100, 127, 129, 255, 300, 4095, 4097, 8192, 8195, 8197, 16384, 20000, 32768, 65519].each do |size|
      assert_raises_message(AgeSh::Error, /not a bucket size/) { read_raw(padded_plaintext(size, 0, tag_data)) }
    end
  end

  it "rejects a length that runs past the record" do
    [125, 126, 1000, 0xFFFF].each do |length|
      assert_raises_message(AgeSh::Error, /claims/) { read_raw(padded_plaintext(128, length, tag_data)) }
    end
    assert_raises_message(AgeSh::Error, /claims/) { read_raw(padded_plaintext(256, 253, tag_data)) }
  end

  it "rejects a padded record inside a padded record" do
    assert_raises_message(AgeSh::Error, /inside a padded/) do
      read_raw(padded_plaintext(128, 0, AgeSh::Constants::TAG_PADDED))
    end
  end

  it "rejects padding that is not zero" do
    assert_raises_message(AgeSh::Error, /padding/) { read_raw(padded_plaintext(128, 0, tag_data, 1_u8)) }
  end

  it "rejects chaff outside a padded record and chaff that carries data" do
    assert_raises_message(AgeSh::Error, /outside a padded/) { read_raw(Bytes[AgeSh::Constants::TAG_CHAFF]) }
    assert_raises_message(AgeSh::Error, /Chaff with a payload/) do
      read_raw(padded_plaintext(128, 1, AgeSh::Constants::TAG_CHAFF))
    end
  end

  it "rejects a padded record too short to hold its own header" do
    [Bytes[AgeSh::Constants::TAG_PADDED], Bytes[AgeSh::Constants::TAG_PADDED, 0_u8, 0_u8]].each do |plain|
      assert_raises_message(AgeSh::Error, /not a bucket size/) { read_raw(plain) }
    end
  end

  it "zeroizes its ciphertext buffer on wipe" do
    sender, receiver = transport_pair
    io = IO::Memory.new
    AgeSh::Framer.write_frame(io, sender.send_frame(AgeSh::Constants::TAG_DATA, "secret".to_slice))
    io.rewind

    reader = ReaderView.new(receiver, io)
    dst = record_dst
    refute_nil reader.next(dst)

    ciphertext = reader.ciphertext
    refute ciphertext.all?(&.zero?), "the spec must start from a buffer that holds a record"

    reader.wipe

    assert ciphertext.all?(&.zero?), "ciphertext must not outlive the reader"
  end
end

# Reads the reader's ciphertext buffer so the spec can see `wipe` overwrite it.
private class ReaderView < AgeSh::RecordReader
  def ciphertext : Bytes
    @ciphertext
  end
end
