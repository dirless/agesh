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
      seen = [] of Bytes

      AgeSh::Pipeline.run(source, window: 2) { |chunk| seen << chunk }

      assert_equal [Bytes[1, 2], Bytes[3], Bytes[4, 5, 6]], seen
    end

    it "hands over a copy of what was read" do
      source = ChunkedReader.new([Bytes[1, 2, 3], Bytes[4, 5, 6]])
      seen = [] of Bytes

      AgeSh::Pipeline.run(source) { |chunk| seen << chunk }

      assert_equal 2, seen.size
      refute_same seen[0], seen[1]
      assert_equal Bytes[1, 2, 3], seen[0]
      assert_equal Bytes[4, 5, 6], seen[1]
    end

    it "yields nothing when the producer ends immediately" do
      seen = [] of Bytes

      AgeSh::Pipeline.run(-> : Bytes? { nil }) { |chunk| seen << chunk }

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
