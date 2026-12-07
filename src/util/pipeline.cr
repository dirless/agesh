module AgeSh
  # Splits a copy loop into a reading fiber and a writing fiber, with a bounded
  # window of chunks in between. A stalled destination (a full socket or pipe)
  # therefore no longer stops the source from being read, at the cost of at most
  # `window` chunks of extra memory per pipeline.
  #
  # The consumer runs on the calling fiber and receives chunks strictly in
  # order, so a stateful sink (the transport counter, or the mutex guarding it)
  # keeps its ordering guarantees.
  module Pipeline
    DEFAULT_WINDOW = 8

    # One chunk on its way from the reader to the writer. `data` is the slice the
    # writer sees; `buffer` is the whole buffer it points into, which the reader
    # reuses for a later chunk once the writer is done with it. The two differ
    # when the payload does not start at the beginning of the buffer.
    private record Chunk, buffer : Bytes, data : Bytes

    # Reads from `source` on a fiber and yields every chunk it reads.
    #
    # The chunk is only valid until the block returns: it is one of `window`
    # recycled buffers, so a sink that keeps the slice (rather than consuming it)
    # must copy it first.
    #
    # `prefix` reserves that many bytes in front of the payload, zeroed for every
    # chunk and not counted in the bytes read. A sink that puts a header byte
    # there (the transport's channel tag) can then encrypt the chunk in place
    # instead of copying it, which is what the bulk paths do.
    def self.run(source : IO, window : Int32 = DEFAULT_WINDOW, prefix : Int32 = 0, &consume : Bytes -> Nil) : Nil
      recycle = Channel(Bytes).new(window)
      window.times { recycle.send(Bytes.new(prefix + Constants::MAX_PAYLOAD_SIZE)) }

      produce = -> : Chunk? do
        buffer = recycle.receive
        count = source.read(buffer[prefix, buffer.size - prefix])
        if count == 0
          nil
        else
          buffer.fill(0u8, 0, prefix)
          Chunk.new(buffer, buffer[0, prefix + count])
        end
      end

      run(produce, window, recycle, &consume)
    end

    # Calls `fill` with one of `window` recycled buffers and yields whatever
    # slice it returns; `fill` returning nil ends the stream. This is the form
    # for producers that write into a buffer they are given rather than reading
    # into it, such as a receiver decrypting a record in place. The slice it
    # returns must point into that buffer.
    #
    # Like `run(source, ...)`, the chunk is only valid until the block returns.
    def self.run_filled(
      fill : Proc(Bytes, Bytes?),
      window : Int32 = DEFAULT_WINDOW,
      buffer_size : Int32 = Constants::MAX_RECORD_SIZE,
      &consume : Bytes -> Nil
    ) : Nil
      recycle = Channel(Bytes).new(window)
      window.times { recycle.send(Bytes.new(buffer_size)) }

      produce = -> : Chunk? do
        buffer = recycle.receive
        if payload = fill.call(buffer)
          Chunk.new(buffer, payload)
        end
      end

      run(produce, window, recycle, &consume)
    end

    # Calls `produce` on a fiber and yields every chunk it returns to the block.
    # `produce` returning nil ends the stream; an exception it raises is
    # re-raised from here once the chunks already handed over are consumed.
    #
    # If the block raises, the producer is stopped at its next hand-off. A
    # producer blocked in its own read stays parked until the caller closes
    # whatever it is reading from, which the caller owns and does as part of
    # teardown.
    def self.run(produce : Proc(Bytes?), window : Int32 = DEFAULT_WINDOW, &consume : Bytes -> Nil) : Nil
      produce_chunk = -> : Chunk? do
        if payload = produce.call
          Chunk.new(payload, payload)
        end
      end

      run(produce_chunk, window, nil, &consume)
    end

    private def self.run(
      produce : Proc(Chunk?),
      window : Int32,
      recycle : Channel(Bytes)?,
      &consume : Bytes -> Nil
    ) : Nil
      chunks = Channel(Chunk?).new(window)
      failure = Channel(Exception?).new(1)

      spawn do
        error = nil
        begin
          while chunk = produce.call
            chunks.send(chunk)
          end
        rescue Channel::ClosedError
          # The consumer stopped early; there is nobody left to deliver to.
        rescue ex
          error = ex
        ensure
          chunks.close
          failure.send(error) rescue nil
        end
      end

      begin
        while chunk = chunks.receive?
          begin
            consume.call(chunk.data)
          ensure
            recycle.try(&.send(chunk.buffer))
          end
        end
      rescue ex
        # Unblock the producer's next send, then report why the consumer stopped.
        chunks.close
        raise ex
      end

      if error = failure.receive?
        raise error
      end
    end
  end
end
