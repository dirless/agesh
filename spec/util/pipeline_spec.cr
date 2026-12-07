require "../support/minitest_helper"

# Returns the chunks it was given, one per read, then EOF.
private class ChunkedReader < IO
  def initialize(@chunks : Array(Bytes))
    @index = 0
  end

  def read(slice : Bytes) : Int32
    return 0 if @index >= @chunks.size
    chunk = @chunks[@index]
    @index += 1
    chunk.copy_to(slice)
    chunk.size
  end

  def write(slice : Bytes) : Nil
    raise "read-only"
  end
end

describe AgeSh::Pipeline do
  describe ".run" do
    it "yields every chunk from the source in order" do
      source = ChunkedReader.new([Bytes[1, 2], Bytes[3], Bytes[4, 5, 6]])
      seen = [] of String

      AgeSh::Pipeline.run(source, window: 2) { |chunk| seen << String.new(chunk) }

      assert_equal ["\x01\x02", "\x03", "\x04\x05\x06"], seen
    end

    it "recycles its buffers instead of allocating one per chunk" do
      source = ChunkedReader.new([Bytes[1], Bytes[2], Bytes[3], Bytes[4]])
      buffers = Set(Pointer(UInt8)).new

      AgeSh::Pipeline.run(source, window: 1) { |chunk| buffers << chunk.to_unsafe }

      assert_equal 1, buffers.size
    end

    it "sizes each chunk to what was actually read" do
      source = ChunkedReader.new([Bytes[1], Bytes[2, 3], Bytes[4, 5, 6]])
      sizes = [] of Int32

      AgeSh::Pipeline.run(source, window: 2) { |chunk| sizes << chunk.size }

      assert_equal [1, 2, 3], sizes
    end

    it "yields the slice a filling producer writes into its buffer" do
      payloads = ["ab", "cde", "f"]
      produced = 0
      fill = ->(buffer : Bytes) : Bytes? do
        return if produced >= payloads.size
        payload = payloads[produced]
        produced += 1
        payload.to_slice.copy_to(buffer[1, payload.bytesize])
        buffer[1, payload.bytesize]
      end
      seen = [] of String

      AgeSh::Pipeline.run_filled(fill, window: 1, buffer_size: 64) { |chunk| seen << String.new(chunk) }

      assert_equal payloads, seen
    end

    it "leaves room for a prefix and yields it in front of the payload" do
      source = ChunkedReader.new([Bytes[1, 2], Bytes[3]])
      chunks = [] of Array(UInt8)

      AgeSh::Pipeline.run(source, window: 1, prefix: 1) do |chunk|
        chunks << chunk.to_a
      end

      # A zeroed byte of headroom in front of every payload, ready for a tag.
      assert_equal [[0, 1, 2], [0, 3]], chunks
    end

    it "keeps the prefix out of the payload it reads" do
      source = ChunkedReader.new([Bytes[9, 9, 9]])
      seen = [] of Int32

      AgeSh::Pipeline.run(source, window: 1, prefix: 2) { |chunk| seen << chunk.size - 2 }

      assert_equal [3], seen
    end

    it "yields nothing when the source is empty" do
      seen = [] of Bytes

      AgeSh::Pipeline.run(IO::Memory.new) { |chunk| seen << chunk }

      assert_equal 0, seen.size
    end

    it "re-raises an error from the producer after delivering what it had" do
      produced = 0
      produce = -> : Bytes? do
        produced += 1
        raise AgeSh::Error.new("read failed") if produced == 3
        Bytes[produced.to_u8]
      end
      seen = [] of Bytes

      error = assert_raises(AgeSh::Error) do
        AgeSh::Pipeline.run(produce, window: 1) { |chunk| seen << chunk }
      end

      assert_equal "read failed", error.message
      assert_equal [Bytes[1_u8], Bytes[2_u8]], seen
    end

    it "stops the producer when the consumer raises" do
      calls = 0
      produce = -> : Bytes? do
        calls += 1
        Bytes[0x01]
      end

      assert_raises(AgeSh::Error) do
        AgeSh::Pipeline.run(produce, window: 1) do |_chunk|
          raise AgeSh::Error.new("write failed")
        end
      end

      # No producer fiber is left running once the consumer has failed: further
      # hand-offs raise Channel::ClosedError inside the pipeline, not here.
      sleep 10.milliseconds
      settled = calls
      sleep 10.milliseconds
      assert_equal settled, calls
    end
  end
end
