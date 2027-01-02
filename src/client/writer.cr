module AgeSh
  module Client
    # Serialises every write on one session's socket.
    #
    # The transport's counter and its seal scratch buffers belong to the
    # session, so two fibers encrypting at the same time interleave records and
    # break every record after them. Every client writer (the stdin fiber, the
    # resize trap, the session-end send) goes through here, which keeps that
    # rule in one place instead of in each proxy.
    #
    # Nothing is sealed after the session end, on any path: the server stops
    # reading there, and a record it never reads makes its close reset the
    # connection and drop the output still on its way. Every send path drops
    # its record once the end has gone out.
    class Writer
      include Rekey::Sink

      # Whether the session end has been sent; set and read under the lock.
      @ended = false

      def initialize(@transport : Transport::Session, @io : IO)
        @lock = WriteLock.new
      end

      def send_frame(tag : UInt8, payload : Bytes) : Nil
        @lock.synchronize do
          return if @ended
          ending(tag)
          Framer.write_frame(@io, @transport.send_frame(tag, payload))
        end
      end

      # A record of an interactive session: padded to a bucket size when it fits.
      def send_padded(tag : UInt8, payload : Bytes) : Nil
        @lock.synchronize do
          return if @ended
          ending(tag)
          Framer.write_frame(@io, @transport.send_padded(tag, payload))
        end
      end

      # A record of a command session: padded to one of the larger buckets when
      # it fits.
      def send_exec(tag : UInt8, payload : Bytes) : Nil
        @lock.synchronize do
          return if @ended
          ending(tag)
          Framer.write_frame(@io, @transport.send_padded(tag, payload, Constants::EXEC_PAD_BUCKETS))
        end
      end

      # The bulk path: `framed[0]` is already the tag and `framed[1, ..]` the
      # payload, so the transport can seal it without copying it first.
      def send_prefaced(framed : Bytes) : Nil
        @lock.synchronize do
          return if @ended
          Framer.write_frame(@io, @transport.send_prefaced(framed))
        end
      end

      # Writes a rekey record and runs the block (which switches the send key)
      # under the same lock, so that no other record is sealed in between: the
      # peer must be able to tell exactly which record is the last under the old
      # key. The key is only switched once the record has been written. Bulk
      # senders make way for it (see `WriteLock`).
      #
      # Nothing is sent, and no key switched, after the session end: the server
      # stops reading there, and a record it has not read when it closes makes
      # the kernel reset the connection and drop the output still on its way.
      # This direction carries nothing more that a new key could protect. The
      # server's direction keeps the key it has, so the output of a command that
      # runs on after the end of its input gets no further exchange.
      def send_rekey(tag : UInt8, payload : Bytes, & : ->) : Bool
        @lock.urgent do
          next false if @ended
          Framer.write_frame(@io, @transport.send_padded(tag, payload))
          yield
          true
        end
      end

      # The bulk path of a command session: `send_prefaced`, except that a
      # record small enough for a bucket is padded.
      def send_bulk(framed : Bytes) : Nil
        @lock.synchronize do
          return if @ended
          Framer.write_frame(@io, @transport.send_bulk(framed))
        end
      end

      # Ends the session: sent when stdin reaches EOF, and as a best effort when
      # a proxy stops for another reason, so a dead socket is not an error here.
      def send_session_end : Nil
        send_exec(Constants::TAG_SESSION_END, Bytes.new(0))
      rescue
      end

      # Callers hold the lock. The session end is the last record of this
      # direction: the server stops reading there, so nothing may be sealed
      # after it, and every send path checks `@ended` before sealing.
      private def ending(tag : UInt8) : Nil
        @ended = true if tag == Constants::TAG_SESSION_END
      end
    end
  end
end
