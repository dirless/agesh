require "./constants"

module AgeSh
  # An absolute deadline over a blocking exchange.
  #
  # A per-read timeout does not bound how long a peer can hold a connection: it
  # only has to send one byte just inside each timeout to keep the exchange
  # open indefinitely. A watchdog fiber closes the IO once the whole span has
  # elapsed, which ends whatever read is blocked on it at once.
  class Deadline
    getter span : Time::Span

    # The watchdog fiber and the caller settle the end of the exchange from
    # different fibers, so the mutex makes the watchdog's check-and-close one
    # step with the caller's cancel: a fired flag a caller re-checks after
    # cancelling is the whole truth.
    @mutex = Mutex.new
    @cancelled = false
    @fired = false
    @cancel = Channel(Nil).new(1)

    def initialize(@io : IO, @span : Time::Span)
      spawn { watch }
    end

    # True once the watchdog has closed the IO because the span elapsed.
    def fired? : Bool
      @fired
    end

    # Runs the block under a deadline and returns its value. When the deadline
    # fires while the block is blocked on `io`, the IO error that closing it
    # raises becomes one `Error` naming the deadline, so a slow peer costs a
    # message rather than a backtrace. The watchdog is cancelled before the
    # block's value escapes, and the fired flag is checked once more after the
    # cancel: a watchdog that fires in between has closed the IO the value came
    # from, and a value over a closed IO is not a result.
    def self.run(io : IO, span : Time::Span, what : String = "handshake", &)
      deadline = new(io, span)
      value = begin
        yield
      rescue ex : IO::Error
        deadline.cancel
        raise ex unless deadline.fired?
        raise Error.new("#{what} did not complete within #{human(span)}")
      ensure
        deadline.cancel
      end
      raise Error.new("#{what} did not complete within #{human(span)}") if deadline.fired?
      value
    end

    # A span written for a person: "60 seconds" rather than "60.0s", and whole
    # milliseconds for the sub-second span a spec uses.
    private def self.human(span : Time::Span) : String
      seconds = span.total_seconds
      if seconds >= 1
        "#{seconds.round.to_i} seconds"
      else
        "#{span.total_milliseconds.round.to_i} milliseconds"
      end
    end

    # Stops the watchdog without touching the IO. Safe to call more than once.
    def cancel : Nil
      @mutex.synchronize do
        return if @cancelled
        @cancelled = true
        @cancel.send(nil)
      end
    end

    private def watch : Nil
      select
      when @cancel.receive
      when timeout(@span)
        # `cancel` may have run between the timeout firing and this branch being
        # selected; closing then would kill an exchange that already finished.
        # Under the mutex this check and the close are one step with `cancel`,
        # so a fired flag the caller sees after cancelling is the whole truth.
        @mutex.synchronize do
          unless @cancelled
            @fired = true
            @io.close
          end
        end
      end
    end
  end
end
