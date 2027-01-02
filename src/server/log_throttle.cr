module AgeSh
  module Server
    # Rate-limits a repeated log line. `admit` says whether a line for `key`
    # may be written now: at most one per `interval` per key. The answer carries
    # how many lines were swallowed since the last one, so the line that does
    # get through can say "(N more)". The table is bounded: when it is full,
    # expired keys are dropped first and a new key is otherwise suppressed.
    #
    # Keys a peer chooses (`forensic: false`, the default — one per source) and
    # fixed forensic keys (`forensic: true`, e.g. `penalize` or
    # `connection-error`) live in separate maps of the same bound, so a flood
    # of fresh sources cannot evict the lines that say what the server is doing
    # to the attacker.
    class LogThrottle
      MAX_KEYS = 1024

      private record Entry, last : Time::Instant, suppressed : Int32

      def initialize(
        @interval : Time::Span = 60.seconds,
        @max_keys : Int32 = MAX_KEYS,
        @clock : Proc(Time::Instant) = -> { Time.instant },
      )
        @entries = Hash(String, Entry).new
        @forensic = Hash(String, Entry).new
        @mutex = Mutex.new
      end

      # nil: suppress this line. Otherwise write it; the value is the number of
      # lines for `key` suppressed since the previous one.
      def admit(key : String, forensic : Bool = false) : Int32?
        now = @clock.call
        @mutex.synchronize do
          entries = forensic ? @forensic : @entries
          if entry = entries[key]?
            if now - entry.last < @interval
              entries[key] = Entry.new(entry.last, entry.suppressed + 1)
              return
            end
            entries[key] = Entry.new(now, 0)
            return entry.suppressed
          end

          if entries.size >= @max_keys
            entries.reject! { |_, e| now - e.last >= @interval }
            return if entries.size >= @max_keys
          end
          entries[key] = Entry.new(now, 0)
          0
        end
      end

      def size : Int32
        @mutex.synchronize { @entries.size + @forensic.size }
      end

      # `message` with a suppressed-count suffix, or nil when throttled.
      def line(key : String, message : String, forensic : Bool = false) : String?
        return unless suppressed = admit(key, forensic: forensic)
        suppressed > 0 ? "#{message} (#{suppressed} similar suppressed)" : message
      end
    end
  end
end
