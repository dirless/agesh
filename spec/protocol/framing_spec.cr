require "../support/minitest_helper"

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
  end
end
