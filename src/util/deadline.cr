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

    # Both flags are written by the watchdog fiber and read by the caller, so
    # they are atomic rather than plain instance vars.
    @cancelled = Atomic(Bool).new(false)
    @fired = Atomic(Bool).new(false)
    @cancel = Channel(Nil).new(1)

    def initialize(@io : IO, @span : Time::Span)
      spawn { watch }
    end

    # True once the watchdog has closed the IO because the span elapsed.
    def fired? : Bool
      @fired.get
    end

    # Runs the block under a deadline and returns its value. When the deadline
    # fires while the block is blocked on `io`, the IO error that closing it
    # raises becomes one `Error` naming the deadline, so a slow peer costs a
    # message rather than a backtrace.
    def self.run(io : IO, span : Time::Span, what : String = "handshake", &)
      deadline = new(io, span)
      begin
        yield
      rescue ex : IO::Error
        raise ex unless deadline.fired?
        raise Error.new("#{what} did not complete within #{human(span)}")
      ensure
        deadline.cancel
      end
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
      return unless @cancelled.swap(true) == false
      @cancel.send(nil)
    end

    private def watch : Nil
      select
      when @cancel.receive
      when timeout(@span)
        # `cancel` may have run between the timeout firing and this branch being
        # selected; closing then would kill an exchange that already finished.
        return if @cancelled.get
        @fired.set(true)
        @io.close
      end
    end
  end
end
