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

    # The status a copy reports when one of its local pumps failed: 255, the
    # status the copy path also uses for a peer that never reported one.
    LOCAL_FAILURE = 255

    # One chunk on its way from the reader to the writer. `data` is the slice the
    # writer sees; `buffer` is the whole buffer it points into, which the reader
    # reuses for a later chunk once the writer is done with it. The two differ
    # when the payload does not start at the beginning of the buffer.
    private record Chunk, buffer : Bytes, data : Bytes

    # Reads from `source` on a fiber and yields every chunk it reads.
    #
    # The chunk is only valid until the block returns: it is one of `window`
    # recycled buffers, so a sink that keeps the slice (rather than consuming it)
    # must copy it first. The buffers are zeroized once the stream ends: the
    # consumer wipes each chunk before recycling it, and a producer that stops
    # without handing its buffer over wipes it on the way out.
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
        begin
          count = source.read(buffer[prefix, buffer.size - prefix])
        rescue ex
          Age::Secure.zeroize(buffer)
          raise ex
        end
        if count == 0
          Age::Secure.zeroize(buffer)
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
    # Like `run(source, ...)`, the chunk is only valid until the block returns,
    # and the buffers are zeroized once the stream ends.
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
        begin
          if payload = fill.call(buffer)
            Chunk.new(buffer, payload)
          else
            Age::Secure.zeroize(buffer)
            nil
          end
        rescue ex
          Age::Secure.zeroize(buffer)
          raise ex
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

    # Runs the two pumps of a copy session and returns the first local failure,
    # or nil when neither pump failed.
    #
    # `forward` carries the local input to the peer and ends the session when it
    # is done; it runs on its own fiber. `deliver` consumes the peer's stream on
    # the calling fiber. The first failure either pump hits is returned, and it
    # cancels the other pump through `cancel` — which closes the socket that
    # pump is parked on — so a local fault can never be mistaken for the peer
    # ending the stream cleanly.
    #
    # The delivery stream ending does not end the session: the forward pump may
    # still be carrying local input, and a failure it records afterwards must
    # not be lost to a status computed too early. So once `deliver` is done —
    # cleanly or not — this stops the pumps through `cancel`, which frees a
    # pump parked on its IO, and waits for the forward pump to settle before
    # reading the first failure. `cancel` must therefore be safe to call when
    # the session ends cleanly, and to call again after a failure has already
    # cancelled it.
    def self.run_copy(forward : -> Nil, deliver : -> Nil, cancel : -> Nil) : Exception?
      failures = FirstFailure.new(cancel)
      forward_done = Channel(Nil).new(1)

      spawn do
        forward.call
      rescue ex
        failures.record(ex)
      ensure
        forward_done.send(nil)
      end

      begin
        deliver.call
      rescue ex
        failures.record(ex)
      end

      failures.stop
      forward_done.receive
      failures.get
    end

    # The status a copy ends with. A failed pump wins over `remote`, the code the
    # peer reported: input that could not be read or output that could not be
    # written was lost whatever the peer said, so a peer that reported success
    # must not turn a broken copy into a successful one.
    def self.exit_status(remote : Int32, failure : Exception?) : Int32
      failure ? LOCAL_FAILURE : remote
    end

    # The first failure of a copy session's two pumps, and the stop that ends
    # them. Both pumps report here, so the hand-off is guarded. `cancel` runs
    # at most once: on the first failure — the ones that follow it are usually
    # the consequences of that cancel — and at the delivery pump's end, which
    # ends the session even when it ended cleanly, leaving the forward pump
    # carrying input the peer will never read.
    private class FirstFailure
      @error : Exception?
      @stopped : Bool

      def initialize(cancel : -> Nil)
        @cancel = cancel
        @mutex = Mutex.new
        @stopped = false
      end

      def record(error : Exception) : Nil
        first = @mutex.synchronize do
          if @error
            false
          else
            @error = error
            true
          end
        end
        stop if first
      end

      def stop : Nil
        once = @mutex.synchronize do
          if @stopped
            false
          else
            @stopped = true
            true
          end
        end
        @cancel.call if once
      end

      def get : Exception?
        @mutex.synchronize { @error }
      end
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
            begin
              chunks.send(chunk)
            rescue Channel::ClosedError
              # The consumer stopped early; the chunk it will never take is
              # wiped here so its plaintext does not linger in the buffer.
              Age::Secure.zeroize(chunk.buffer) if recycle
              break
            end
          end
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
            # The buffer belongs to the pipeline only when it allocated the
            # buffers itself; with no recycle channel the caller owns them and
            # zeroizes them itself.
            if owner = recycle
              Age::Secure.zeroize(chunk.buffer)
              owner.send(chunk.buffer)
            end
          end
        end
      rescue ex
        # Unblock the producer's next send, then report why the consumer
        # stopped. Chunks queued behind the failure never reach the block, so
        # their buffers are wiped here instead.
        chunks.close
        while queued = chunks.receive?
          Age::Secure.zeroize(queued.buffer) if recycle
        end
        raise ex
      end

      if error = failure.receive?
        raise error
      end
    end
  end
end
