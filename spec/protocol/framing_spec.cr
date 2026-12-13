require "../support/minitest_helper"

# A stream holding nothing but a 4-byte big-endian length header.
private def framing_header_only(length : UInt32) : IO::Memory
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
private def framing_parse_error(&) : AgeSh::Error?
  yield
  nil
rescue ex : AgeSh::Error
  ex
end

describe AgeSh::Framer do
  describe ".write_message / .read_message" do
    it "round-trips a small payload" do
      io = IO::Memory.new
      payload = Bytes[0x01, 0x02, 0x03]
      AgeSh::Framer.write_message(io, payload)
      io.rewind
      result = AgeSh::Framer.read_message(io)
      assert_equal payload, result
    end

    it "round-trips a larger payload" do
      io = IO::Memory.new
      payload = Random::Secure.random_bytes(4096)
      AgeSh::Framer.write_message(io, payload)
      io.rewind
      result = AgeSh::Framer.read_message(io)
      assert_equal payload, result
    end

    it "round-trips an empty payload" do
      io = IO::Memory.new
      payload = Bytes.new(0)
      AgeSh::Framer.write_message(io, payload)
      io.rewind
      result = AgeSh::Framer.read_message(io)
      assert_equal 0, result.size
    end

    it "round-trips multiple messages sequentially" do
      io = IO::Memory.new
      messages = [
        Bytes[0x01],
        Bytes[0xFF, 0xFE, 0xFD, 0xFC],
        Random::Secure.random_bytes(1024),
        Bytes.new(0),
      ]
      messages.each { |message| AgeSh::Framer.write_message(io, message) }
      io.rewind
      messages.each do |expected|
        result = AgeSh::Framer.read_message(io)
        assert_equal expected, result
      end
    end
  end

  describe ".frame / .write_frame" do
    it "prefixes a record already sitting in a buffer and writes it as one frame" do
      payload = Random::Secure.random_bytes(1024)
      buffer = Bytes.new(AgeSh::Framer::FRAME_HEADER_SIZE + payload.size)
      payload.copy_to(buffer[AgeSh::Framer::FRAME_HEADER_SIZE, payload.size])

      frame = AgeSh::Framer.frame(buffer, payload.size)
      assert_equal AgeSh::Framer::FRAME_HEADER_SIZE + payload.size, frame.size
      assert_equal payload.size.to_u32, IO::ByteFormat::BigEndian.decode(UInt32, frame[0, 4])

      io = IO::Memory.new
      AgeSh::Framer.write_frame(io, frame)
      io.rewind
      assert_equal payload, AgeSh::Framer.read_message(io)
    end

    it "round-trips several frames in a row" do
      payloads = [Bytes[0x01], Bytes[0xFF, 0xFE], Bytes.new(0)]
      io = IO::Memory.new
      payloads.each do |payload|
        buffer = Bytes.new(AgeSh::Framer::FRAME_HEADER_SIZE + payload.size)
        payload.copy_to(buffer[AgeSh::Framer::FRAME_HEADER_SIZE, payload.size])
        AgeSh::Framer.write_frame(io, AgeSh::Framer.frame(buffer, payload.size))
      end
      io.rewind
      payloads.each do |expected|
        assert_equal expected, AgeSh::Framer.read_message(io)
      end
    end
  end

  describe ".read_message" do
    it "raises on unexpected EOF" do
      io = IO::Memory.new(Bytes[0x00, 0x00, 0x01, 0x00]) # length=256 but no data
      io.rewind
      assert_raises_message(AgeSh::Error, /Unexpected EOF/) do
        AgeSh::Framer.read_message(io)
      end
    end

    it "raises when the declared length exceeds the record limit and names the limit" do
      limit = AgeSh::Constants::MAX_RECORD_SIZE
      {limit + 1, UInt32::MAX}.each do |length|
        io = IO::Memory.new
        header = Bytes.new(AgeSh::Framer::FRAME_HEADER_SIZE)
        IO::ByteFormat::BigEndian.encode(length.to_u32, header)
        io.write(header)
        io.rewind

        error = assert_raises_message(AgeSh::Error, /Frame too large: #{length} > #{limit}/) do
          AgeSh::Framer.read_message(io)
        end
        assert_includes error.message.to_s, limit.to_s
      end
    end

    it "refuses a header above a per-call cap before reading or allocating the payload" do
      [1, 2, 100, AgeSh::Constants::MAX_RECORD_SIZE].each do |max|
        {max + 1, AgeSh::Constants::MAX_RECORD_SIZE + 1, UInt32::MAX}.each do |length|
          next if length <= max
          io = framing_header_only(length.to_u32)
          assert_raises_message(AgeSh::Error, /Frame too large: #{length} > #{max}/) do
            AgeSh::Framer.read_message(io, max)
          end
          # Only the header was consumed; the payload was never asked for.
          assert_equal AgeSh::Framer::FRAME_HEADER_SIZE, io.pos
        end
      end
    end

    it "accepts a frame of exactly the per-call cap and of every smaller size" do
      [0, 1, 99, 100].each do |size|
        payload = Random::Secure.random_bytes(size)
        io = IO::Memory.new(spec_wire_frame(payload))
        assert_equal payload, AgeSh::Framer.read_message(io, 100)
        assert_equal AgeSh::Framer::FRAME_HEADER_SIZE + size, io.pos
      end
    end

    it "never reads more than the cap from a stream that keeps going" do
      stream = IO::Memory.new
      stream.write(spec_frame_header(100_u32))
      stream.write(Bytes.new(1000, 7_u8))
      stream.rewind
      assert_equal 100, AgeSh::Framer.read_message(stream, 100).size
      assert_equal 104, stream.pos
    end

    it "accepts a length of exactly the record limit with a complete payload" do
      limit = AgeSh::Constants::MAX_RECORD_SIZE
      payload = Random::Secure.random_bytes(limit)
      io = IO::Memory.new
      header = Bytes.new(AgeSh::Framer::FRAME_HEADER_SIZE)
      IO::ByteFormat::BigEndian.encode(limit.to_u32, header)
      io.write(header)
      io.write(payload)
      io.rewind

      assert_equal payload, AgeSh::Framer.read_message(io)
    end

    it "returns an empty payload for a zero-length frame and reads nothing more" do
      io = IO::Memory.new
      header = Bytes.new(AgeSh::Framer::FRAME_HEADER_SIZE)
      io.write(header)
      io.write_byte(0x7F_u8)
      io.rewind

      assert_equal 0, AgeSh::Framer.read_message(io).size
      assert_equal 0x7F_u8, io.read_byte
    end

    # Table-driven corpus: this is the pre-session parser, so a hostile header
    # may only produce an AgeSh::Error or a message. Nothing else may escape it.
    it "raises nothing but AgeSh::Error for a corpus of hostile headers" do
      limit = AgeSh::Constants::MAX_RECORD_SIZE
      # Zero is left out on purpose: an empty message is well formed here and
      # is covered by its own case above.
      lengths = [
        0xFFFFFFFF_u32,
        0x80000000_u32,
        0x7FFFFFFF_u32,
        (limit - 1).to_u32,
        (limit + 1).to_u32,
      ]

      lengths.each do |length|
        io = framing_header_only(length)
        error = framing_parse_error { AgeSh::Framer.read_message(io) }

        # A truncation or an oversized frame, both reported as an Error.
        refute_nil error, "a #{length}-byte frame with no payload must fail"
      end

      (0..3).each do |size|
        io = IO::Memory.new(Bytes.new(size))
        error = framing_parse_error { AgeSh::Framer.read_message(io) }

        assert_includes error.try(&.message).to_s, "Unexpected EOF"
      end
    end
  end
end
