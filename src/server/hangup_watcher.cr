module AgeSh
  module Server
    # Notices a client that left while nothing is reading its socket.
    #
    # A session whose child does not read stdin stops reading the socket too, so
    # an end of stream queued behind the client's last data is never seen. This
    # asks the kernel about the socket instead, which needs no read.
    #
    # A client's FIN can itself be stuck: a peer that closed with data still
    # unsent cannot deliver it until the receive window opens. So while a write
    # to the child is stalled an empty data record is sent now and then. A live
    # client writes nothing for it; a closed socket answers it with a reset.
    #
    # A live client with a slow child is never cut off: it has not closed, so
    # there is nothing to report however long the write stalls.
    class HangupWatcher
      INTERVAL    = 250.milliseconds
      STALL_AFTER = 1.second

      # The writing fiber marks and clears the stall, the watching fiber reads
      # them and decides about a heartbeat, and a heartbeat fiber clears the
      # sending flag. The mutex makes each fiber see the others' state whole.
      @mutex = Mutex.new
      @stalled_since : Time::Instant?
      @sending = false

      def initialize(@socket : Socket, @heartbeat : -> Nil, @on_hangup : -> Nil)
        @stopped = Channel(Nil).new
      end

      # Whether the peer has closed or reset the connection. Never blocks: a
      # poll with a timeout would park every fiber on the thread.
      def self.hung_up?(socket : Socket) : Bool
        return false if socket.closed?
        events = LibC::POLLERR | LibC::POLLHUP | LibC::POLLRDHUP
        entry = LibC::Pollfd.new(fd: socket.fd, events: LibC::POLLRDHUP)
        LibC.poll(pointerof(entry), 1, 0) > 0 && (entry.revents & events) != 0
      end

      # Marks the block as a write to the child, which may stall.
      def writing(& : -> T) : T forall T
        @mutex.synchronize { @stalled_since = Time.instant }
        begin
          yield
        ensure
          @mutex.synchronize { @stalled_since = nil }
        end
      end

      def start : Nil
        spawn do
          loop do
            select
            when @stopped.receive?
              break
            when timeout(INTERVAL)
              break if @socket.closed?
              if HangupWatcher.hung_up?(@socket)
                Logger.debug("Client hung up")
                @on_hangup.call
                break
              end
              send_heartbeat
            end
          end
        rescue ex
          Logger.debug("Hangup watcher error: #{ex.message}")
        end
      end

      def stop : Nil
        @stopped.close
      end

      # Sent on its own fiber: a client that is not reading can block the send,
      # and the watch has to go on meanwhile.
      private def send_heartbeat : Nil
        @mutex.synchronize do
          since = @stalled_since
          return if @sending || since.nil? || Time.instant - since < STALL_AFTER
          @sending = true
        end
        spawn do
          @heartbeat.call
        rescue ex
          Logger.debug("Heartbeat failed: #{ex.message}")
        ensure
          @mutex.synchronize { @sending = false }
        end
      end
    end
  end
end
