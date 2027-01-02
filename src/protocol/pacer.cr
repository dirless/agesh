module AgeSh
  # Hides keystroke timing in an interactive session, on both ends.
  #
  # While a pacer is active it sends exactly one smallest-bucket padded record
  # per tick: the pending data if there is any, chaff if not. An observer then
  # sees the same steady stream whether a key was pressed, whether the other end
  # echoed it, or whether it answered chaff with chaff. Outside the active
  # window data goes out at once, which is what lets the first keystroke
  # through without delay.
  #
  # The client's pacer is activated by its own input and stays active for a
  # random 1 to 2 s after the last of it. The server's is activated by any
  # record it receives and stays active for a fixed 250 ms after the last one.
  #
  # Every record is sealed by the `send` proc, which goes through the session's
  # single writer. Writes are ordered by one lock, which is held while sealing
  # and writing but never while sleeping or waiting for room. The fields that
  # decide what to send have a lock of their own that is never held across a
  # write, so noting a received record or closing never waits for a peer.
  class Pacer
    TICK          = 20.milliseconds
    SERVER_LINGER = 250.milliseconds
    # The most data that can wait for a tick. A reader that would exceed it
    # blocks until a tick has made room, so a slow peer holds back the reader
    # instead of growing a queue.
    PENDING_CAP = 1024
    # The largest payload that fits the smallest bucket: this is what is paced.
    SMALL = Constants::PAD_BUCKETS[0] - Constants::PADDED_HEADER_SIZE

    alias Send = Proc(UInt8, Bytes, Nil)

    # 1 to 2 s, from the system's secure random source.
    def self.client_linger : Time::Span
      (1000 + Random::Secure.rand(1001)).milliseconds
    end

    @pending = Bytes.new(PENDING_CAP)
    @pending_size = 0
    # Holds what is being sent while the state lock is not held; only a holder
    # of the send lock touches it.
    @out = Bytes.new(PENDING_CAP)
    @deadline : Time::Instant?
    @done = false
    @started = false

    # `linger` says how long the active window lasts after each activation.
    # `activates_on_submit` is true for the client, whose own data starts the
    # window; the server calls `touch` for each record it receives instead.
    # `tick` and `clock` are there so that specs need not wait.
    def initialize(
      @send : Send,
      @linger : -> Time::Span,
      @activates_on_submit : Bool,
      @tick : Time::Span = TICK,
      @clock : -> Time::Instant = -> { Time.instant },
    )
      # Two locks. `@state` guards the fields above and is never held while
      # writing, so that `touch` and `close` cannot stall behind a peer that has
      # stopped reading. `@sending` orders the writes and is held for each.
      @state = Mutex.new
      @sending = Mutex.new
      @wake = Channel(Nil).new(1)
      @space = Channel(Nil).new(1)
      @stopped = Channel(Nil).new
    end

    # Starts the fiber that sends the ticks. It ends with `close`, with the
    # last record of the session, and when a send fails.
    def start : Nil
      @state.synchronize do
        return if @started || @done
        @started = true
      end
      spawn run
    end

    # Waits for the tick fiber to end, up to `timeout`. True when it has.
    def join(timeout : Time::Span) : Bool
      return true unless @started
      select
      when @stopped.receive?
        true
      when timeout(timeout)
        false
      end
    end

    # Ends the pacer: nothing more is queued, and everything waiting on it is
    # released. It does not wait for a write in progress; closing the socket
    # is what ends that.
    def close : Nil
      end_session
    end

    # Overwrites the buffers holding keystroke bytes. Call once the session is
    # over, after `close`: the state lock rules out any further queueing, and
    # the send lock waits out a write still in progress before the send buffer
    # is zeroized.
    def wipe : Nil
      @state.synchronize { Age::Secure.zeroize(@pending) }
      @sending.synchronize { Age::Secure.zeroize(@out) }
    end

    # The server calls this for every record it receives (data, resize, chaff).
    def touch : Nil
      @state.synchronize do
        activate(@clock.call) unless @done
      end
    end

    # Queues or sends data (TAG_DATA). Returns false once the pacer has ended,
    # which tells a pump to stop. Data that does not fit the smallest bucket, or
    # that arrives outside the active window, is sent at once after anything
    # already pending; a small chunk inside the window waits for the next tick,
    # and blocks while the pending room is full. There is one data reader per
    # session, so data keeps the order it was submitted in.
    def submit_data(data : Bytes) : Bool
      return true if data.empty?

      loop do
        direct = false
        @state.synchronize do
          return false if @done
          now = @clock.call
          was_active = active?(now)
          activate(now) if @activates_on_submit

          if was_active && data.size <= SMALL
            if @pending_size + data.size <= PENDING_CAP
              data.copy_to(@pending[@pending_size, data.size])
              @pending_size += data.size
              return true
            end
          else
            direct = true
          end
        end

        if direct
          @sending.synchronize do
            return false if finished?
            flush_pending
            @send.call(Constants::TAG_DATA, data)
          end
          return true
        end

        # No room: it comes when a tick drains the pending data.
        select
        when @space.receive
        when timeout(@tick * 5)
        end
      end
    end

    # Sends a record that is not data, after anything pending and at once.
    # `final` marks the last record of the session: nothing is sent after it.
    def submit_control(tag : UInt8, payload : Bytes, final : Bool = false) : Bool
      @sending.synchronize do
        return false if finished?
        flush_pending
        @send.call(tag, payload)
        end_session if final
      end
      true
    end

    # One tick, public so that specs can drive it. Inside the window it sends
    # one smallest-bucket record, with pending data or with chaff; after the
    # window it only flushes what is still pending.
    def tick : Nil
      @sending.synchronize do
        active = @state.synchronize do
          return if @done
          active?(@clock.call)
        end
        unless active
          flush_pending
          return
        end

        chunk = take(SMALL)
        if chunk.empty?
          @send.call(Constants::TAG_CHAFF, Bytes.empty)
        else
          @send.call(Constants::TAG_DATA, chunk)
        end
      end
    end

    private def run : Nil
      loop do
        break if finished?
        tick
        # Pending data keeps it going too: the window may have ended during the
        # tick, and nothing would wake it for what the tick left behind.
        if @state.synchronize { active?(@clock.call) || @pending_size > 0 }
          sleep @tick
        else
          # Idle: park until something activates the pacer or ends it.
          @wake.receive
        end
      end
    rescue ex
      Logger.debug("Pacer stopped: #{ex.message}")
      end_session
    ensure
      @stopped.close
    end

    private def finished? : Bool
      @state.synchronize { @done }
    end

    private def end_session : Nil
      @state.synchronize { @done = true }
      poke(@wake)
      poke(@space)
    end

    # Callers hold the state lock.
    private def active?(now : Time::Instant) : Bool
      if deadline = @deadline
        now < deadline
      else
        false
      end
    end

    # Callers hold the state lock.
    private def activate(now : Time::Instant) : Nil
      was_active = active?(now)
      @deadline = now + @linger.call
      poke(@wake) unless was_active
    end

    # Moves up to `limit` pending bytes into the send buffer and returns them.
    # Callers hold the send lock.
    private def take(limit : Int32) : Bytes
      @state.synchronize do
        size = Math.min(@pending_size, limit)
        @pending[0, size].copy_to(@out[0, size])
        @pending_size -= size
        @pending[size, @pending_size].move_to(@pending[0, @pending_size])
        poke(@space) if size > 0
        @out[0, size]
      end
    end

    # Sends everything pending as one record. Callers hold the send lock.
    private def flush_pending : Nil
      chunk = take(PENDING_CAP)
      @send.call(Constants::TAG_DATA, chunk) unless chunk.empty?
    end

    private def poke(channel : Channel(Nil)) : Nil
      select
      when channel.send(nil)
      else
      end
    end
  end
end
