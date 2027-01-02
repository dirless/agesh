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

# Fails like a local input does (a dropped terminal, an EIO on the pty), rather
# than ending the stream the way a clean end of file would.
private class FailingReader < IO
  def initialize(@error : Exception)
  end

  def read(slice : Bytes) : Int32
    raise @error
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

  describe ".run_copy" do
    it "reports a local output write failure instead of the remote exit 0" do
      # The record pump reads ahead, so the remote status can already be stored
      # when an earlier chunk fails to reach stdout.
      remote_status = 0
      stdin = Channel(Nil).new(1)
      cancelled = false

      deliver = -> : Nil do
        AgeSh::Pipeline.run(ChunkedReader.new([Bytes[1, 2, 3]]), window: 1) do |_chunk|
          raise IO::Error.new("No space left on device")
        end
      end
      cancel = -> : Nil do
        cancelled = true
        stdin.close
      end

      failure = AgeSh::Pipeline.run_copy(-> : Nil { stdin.receive }, deliver, cancel)

      assert_equal "No space left on device", failure.try(&.message)
      assert cancelled, "the failing pump must cancel the other one"
      assert_equal AgeSh::Pipeline::LOCAL_FAILURE,
        AgeSh::Pipeline.exit_status(remote_status, failure)
    end

    it "reports a local input read failure instead of a clean end" do
      cancelled = Channel(Nil).new(1)

      forward = -> : Nil do
        AgeSh::Pipeline.run(FailingReader.new(IO::Error.new("Input/output error"))) { }
      end
      # The record pump is parked on the socket; the failed input pump is what
      # ends it, exactly as closing the socket does in the copy tunnel.
      deliver = -> : Nil do
        cancelled.receive
        raise IO::Error.new("Closed stream")
      end
      cancel = -> : Nil do
        cancelled.send(nil) rescue nil
      end

      failure = AgeSh::Pipeline.run_copy(forward, deliver, cancel)

      assert_equal "Input/output error", failure.try(&.message)
      assert_equal AgeSh::Pipeline::LOCAL_FAILURE, AgeSh::Pipeline.exit_status(0, failure)
    end

    it "keeps the remote status of a clean copy, stopping the pumps at the end" do
      forwarded = [] of String
      finished = Channel(Nil).new(1)
      cancelled = false

      forward = -> : Nil do
        AgeSh::Pipeline.run(ChunkedReader.new(["ab".to_slice, "c".to_slice])) do |chunk|
          forwarded << String.new(chunk)
        end
        finished.send(nil)
      end
      deliver = -> : Nil { finished.receive }
      cancel = -> : Nil { cancelled = true }

      failure = AgeSh::Pipeline.run_copy(forward, deliver, cancel)

      assert_nil failure
      # The delivery pump's end stops the pumps even when it ended cleanly: a
      # forward pump parked on local input would otherwise sit on input the peer
      # will never read. Nothing failed, so the remote status stands.
      assert cancelled
      assert_equal ["ab", "c"], forwarded
      assert_equal 0, AgeSh::Pipeline.exit_status(0, nil)
    end

    it "waits for the forward pump, so a failure it records after the delivery pump ended is not lost" do
      remote_ended = Channel(Nil).new(1)

      forward = -> : Nil do
        remote_ended.receive
        raise IO::Error.new("late write failure")
      end
      deliver = -> : Nil { remote_ended.send(nil) }
      cancel = -> : Nil { }

      failure = AgeSh::Pipeline.run_copy(forward, deliver, cancel)

      assert_equal "late write failure", failure.try(&.message)
      assert_equal AgeSh::Pipeline::LOCAL_FAILURE, AgeSh::Pipeline.exit_status(0, failure)
    end
  end

  describe ".exit_status" do
    it "keeps the code the remote end reported" do
      assert_equal 0, AgeSh::Pipeline.exit_status(0, nil)
      assert_equal 3, AgeSh::Pipeline.exit_status(3, nil)
    end

    it "overrides a remote success with a local failure" do
      error = IO::Error.new("write failed")

      assert_equal AgeSh::Pipeline::LOCAL_FAILURE, AgeSh::Pipeline.exit_status(0, error)
      assert AgeSh::Pipeline::LOCAL_FAILURE != 0
    end
  end
end
