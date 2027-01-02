module AgeSh
  module Server
    # Serialises everything the server writes on one connection's data channel.
    #
    # The transport's counter and its seal scratch buffers belong to the session,
    # so two fibers encrypting at the same time would interleave records and
    # break every record after them. Both the PTY and the exec proxy write
    # through here, which keeps that rule in one place instead of in each proxy.
    #
    # Nothing is sealed after the exit code, on any path: the client stops
    # reading there, and a record it never reads makes its close reset the
    # connection. Every send path drops its record once the end has gone out.
    class DataChannel
      include Rekey::Sink

      # Whether the session end has been sent; set and read under the lock.
      @ended = false

      def initialize(@transport : Transport::Session, @socket : TCPSocket)
        @lock = WriteLock.new
      end

      def send_frame(tag : UInt8, payload : Bytes) : Nil
        @lock.synchronize do
          return if @ended
          ending(tag)
          Framer.write_frame(@socket, @transport.send_frame(tag, payload))
        end
      end

      # A record of a PTY session: padded to a bucket size when it fits.
      def send_padded(tag : UInt8, payload : Bytes) : Nil
        @lock.synchronize do
          return if @ended
          ending(tag)
          Framer.write_frame(@socket, @transport.send_padded(tag, payload))
        end
      end

      # A record of a command session: padded to one of the larger buckets when
      # it fits.
      def send_exec(tag : UInt8, payload : Bytes) : Nil
        @lock.synchronize do
          return if @ended
          ending(tag)
          Framer.write_frame(@socket, @transport.send_padded(tag, payload, Constants::EXEC_PAD_BUCKETS))
        end
      end

      # The bulk path: `framed[0]` is already the tag and `framed[1, ..]` the
      # payload, so the transport can seal it without copying it first.
      def send_prefaced(framed : Bytes) : Nil
        @lock.synchronize do
          return if @ended
          Framer.write_frame(@socket, @transport.send_prefaced(framed))
        end
      end

      # Writes a rekey record and runs the block (which switches the send key)
      # under the same lock, so that no other record is sealed in between: the
      # peer must be able to tell exactly which record is the last under the old
      # key. The key is only switched once the record has been written. Bulk
      # senders make way for it (see `WriteLock`).
      #
      # Nothing is sent, and no key switched, after the session end: the client
      # stops reading at the exit code, and a record it has not read when it
      # closes makes the kernel reset the connection. A reply that waits for
      # the lock when the end goes out is dropped, not written behind it; this
      # direction keeps the key it has, and the exchange simply does not finish.
      def send_rekey(tag : UInt8, payload : Bytes, & : ->) : Bool
        @lock.urgent do
          next false if @ended
          Framer.write_frame(@socket, @transport.send_padded(tag, payload))
          yield
          true
        end
      end

      # The bulk path of a command session: `send_prefaced`, except that a
      # record small enough for a bucket is padded.
      def send_bulk(framed : Bytes) : Nil
        @lock.synchronize do
          return if @ended
          Framer.write_frame(@socket, @transport.send_bulk(framed))
        end
      end

      # The hangup watcher's heartbeat: an empty data record that keeps a
      # stalled write alive (see `HangupWatcher`), padded like the rest of the
      # session. Like a rekey record it is dropped once the session end has
      # gone out: stopping the watcher does not cancel a heartbeat already
      # parked on the lock, and one that trails the exit code would trail it
      # unread.
      def send_heartbeat : Nil
        @lock.synchronize do
          return if @ended
          Framer.write_frame(@socket, @transport.send_padded(Constants::TAG_DATA, Bytes.empty))
        end
      end

      # Callers hold the lock. The exit code is the server's session end: the
      # client stops reading there, so nothing may be sealed after it, and
      # every send path checks `@ended` before sealing. The server never sends
      # TAG_SESSION_END; the client's end comes to it as a read, not a write.
      private def ending(tag : UInt8) : Nil
        @ended = true if tag == Constants::TAG_EXIT_CODE
      end
    end
  end
end
