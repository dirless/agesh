module AgeSh
  module Server
    # Serialises everything the server writes on one connection's data channel.
    #
    # The transport's counter and its seal scratch buffers belong to the session,
    # so two fibers encrypting at the same time would interleave records and
    # break every record after them. Both the PTY and the exec proxy write
    # through here, which keeps that rule in one place instead of in each proxy.
    class DataChannel
      include Rekey::Sink

      def initialize(@transport : Transport::Session, @socket : TCPSocket)
        @lock = WriteLock.new
      end

      def send_frame(tag : UInt8, payload : Bytes) : Nil
        @lock.synchronize do
          Framer.write_frame(@socket, @transport.send_frame(tag, payload))
        end
      end

      # A record of a PTY session: padded to a bucket size when it fits.
      def send_padded(tag : UInt8, payload : Bytes) : Nil
        @lock.synchronize do
          Framer.write_frame(@socket, @transport.send_padded(tag, payload))
        end
      end

      # A record of a command session: padded to one of the larger buckets when
      # it fits.
      def send_exec(tag : UInt8, payload : Bytes) : Nil
        @lock.synchronize do
          Framer.write_frame(@socket, @transport.send_padded(tag, payload, Constants::EXEC_PAD_BUCKETS))
        end
      end

      # The bulk path: `framed[0]` is already the tag and `framed[1, ..]` the
      # payload, so the transport can seal it without copying it first.
      def send_prefaced(framed : Bytes) : Nil
        @lock.synchronize do
          Framer.write_frame(@socket, @transport.send_prefaced(framed))
        end
      end

      # Writes a rekey record and runs the block (which switches the send key)
      # under the same lock, so that no other record is sealed in between: the
      # peer must be able to tell exactly which record is the last under the old
      # key. The key is only switched once the record has been written. Bulk
      # senders make way for it (see `WriteLock`).
      def send_rekey(tag : UInt8, payload : Bytes, & : ->) : Nil
        @lock.urgent do
          Framer.write_frame(@socket, @transport.send_padded(tag, payload))
          yield
        end
      end

      # The bulk path of a command session: `send_prefaced`, except that a
      # record small enough for a bucket is padded.
      def send_bulk(framed : Bytes) : Nil
        @lock.synchronize do
          Framer.write_frame(@socket, @transport.send_bulk(framed))
        end
      end
    end
  end
end
