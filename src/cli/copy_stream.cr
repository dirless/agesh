module AgeSh
  module CopyCLI
    # The rsync core's IO over one command session: what the core reads is the
    # session's data records, and what it writes is sent as data records.
    #
    # Reading and writing never wait for each other. One fiber of its own reads
    # the session, decrypts each record and hands its payload over a bounded
    # channel, so the socket is only ever read by that fiber and a read of the
    # core never waits for a write of the core. `read` takes the next payload
    # from the channel; `write` seals and sends under the writer's lock.
    #
    # Writes are gathered into records of up to a full payload, so the core's many
    # small frames do not each cost a record. The buffer goes out when it is
    # full, when the core flushes, and before the session end.
    #
    # Nothing is sent after the session end: `close` sends it once and every
    # later write fails. The status of the remote command arrives after that,
    # and the reader fiber takes it; `drain` waits until the stream has ended,
    # which leaves the status in the reader.
    class SessionStream < IO
      # The most a single data record carries.
      WRITE_CHUNK = Constants::MAX_PAYLOAD_SIZE

      # How many received payloads may wait for the core to read them. Each one
      # is at most a record, so this bounds what the reader fiber holds.
      WINDOW = 16

      # Set once the peer has sent any data, so a failure before the first byte
      # can be told apart from a failure of the transfer itself.
      getter? received_data : Bool = false

      # Whether the session end has been sent.
      getter? ended : Bool = false

      # Payload bytes moved so far in each direction, and what to call when more
      # have: the progress line reads them.
      getter sent : Int64 = 0_i64
      getter received : Int64 = 0_i64
      property on_traffic : Proc(Nil)? = nil

      @closed = false
      @failure : Exception? = nil

      def initialize(@reader : TunnelReader, @writer : Client::Writer)
        @chunks = Channel(Bytes).new(WINDOW)
        @in_buffer = Bytes.new(Constants::MAX_RECORD_SIZE)
        @pending = Bytes.empty
        # Framed buffer: the tag, then up to one payload.
        @out = Bytes.new(1 + WRITE_CHUNK)
        @out_size = 0
        spawn { receive_loop }
      end

      def read(slice : Bytes) : Int32
        return 0 if slice.empty?

        if @pending.empty?
          chunk = @chunks.receive?
          unless chunk
            failure = @failure
            raise IO::Error.new(failure.message, cause: failure) if failure
            return 0
          end
          @pending = chunk
        end

        count = Math.min(slice.size, @pending.size)
        slice.copy_from(@pending[0, count])
        if count == @pending.size
          # The payload has been handed over whole; its bytes must not outlive
          # the chunk.
          zeroize_chunk(@pending)
          @pending = Bytes.empty
        else
          @pending = @pending[count..]
        end
        @received += count
        @on_traffic.try(&.call)
        count
      end

      def write(slice : Bytes) : Nil
        raise IO::Error.new("the session has ended") if @ended || @closed

        offset = 0
        while offset < slice.size
          count = Math.min(WRITE_CHUNK - @out_size, slice.size - offset)
          slice[offset, count].copy_to(@out[1 + @out_size, count])
          @out_size += count
          offset += count
          send_buffered if @out_size == WRITE_CHUNK
        end
      end

      def flush : Nil
        send_buffered
      end

      # Ends the session: sends what is buffered and then the session end. The
      # socket stays open, so the remote command's status can still be read.
      def close : Nil
        return if @closed
        @closed = true
        send_buffered
        # The gather buffer held the core's plaintext up to this point; once the
        # session end has gone out it is wiped rather than left in the heap.
        Age::Secure.zeroize(@out)
        @out_size = 0
        @ended = true
        @writer.send_session_end
      end

      def closed? : Bool
        @closed
      end

      # Waits until the peer has ended the stream, discarding what it still
      # sends, and returns true. With `within`, gives up after that long and
      # returns false. Either way the reader holds whatever status arrived.
      def drain(within : Time::Span? = nil) : Bool
        done = Channel(Nil).new(1)
        spawn do
          while chunk = @chunks.receive?
            # The core has stopped reading, so the payloads still queued are
            # discarded; wipe them on the way out.
            zeroize_chunk(chunk)
          end
          done.send(nil)
        end
        unless within
          done.receive
          return true
        end

        select
        when done.receive
          true
        when timeout(within)
          false
        end
      end

      # The one fiber that reads the session. It ends when the stream does, or
      # on a failure, which `read` then raises.
      private def receive_loop : Nil
        loop do
          payload = @reader.next_payload(@in_buffer)
          break unless payload
          @received_data = true
          @chunks.send(payload.dup)
        end
      rescue ex : AgeSh::Error
        @failure = IO::Error.new(ex.message, cause: ex)
      rescue ex : Exception
        @failure = ex
      ensure
        @chunks.close
        # The record buffer held decrypted plaintext for the whole session; the
        # payloads handed out are dups of it, so it is wiped once this fiber is
        # the only owner left.
        Age::Secure.zeroize(@in_buffer)
      end

      private def send_buffered : Nil
        return if @out_size.zero?
        @out[0] = Constants::TAG_DATA
        @writer.send_bulk(@out[0, 1 + @out_size])
        @sent += @out_size
        @on_traffic.try(&.call)
        @out_size = 0
      end

      # Wipes a received payload chunk once `read` has handed it over whole or
      # `drain` is discarding it, so session plaintext does not outlive the
      # transfer in the heap.
      private def zeroize_chunk(chunk : Bytes) : Nil
        Age::Secure.zeroize(chunk)
      end
    end
  end
end
