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

    # Reads from `source` on a fiber and yields every chunk it returns.
    def self.run(source : IO, window : Int32 = DEFAULT_WINDOW, &consume : Bytes -> Nil) : Nil
      buf = Bytes.new(Constants::MAX_PAYLOAD_SIZE)
      produce = -> : Bytes? do
        count = source.read(buf)
        count == 0 ? nil : buf[0, count].dup
      end
      run(produce, window, &consume)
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
      chunks = Channel(Bytes?).new(window)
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
          consume.call(chunk)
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
