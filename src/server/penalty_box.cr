module AgeSh
  module Server
    # The key under which a source is counted: IPv4 by /32, IPv6 by /64 (a
    # single subscriber holds a whole /64, so per-address counting is free for
    # it), and an IPv4-mapped IPv6 address as the IPv4 address it stands for.
    module SourceKey
      def self.of(address : String) : String
        v6 = uninitialized LibC::In6Addr
        if LibC.inet_pton(LibC::AF_INET6, address, pointerof(v6).as(Void*)) == 1
          bytes = pointerof(v6).as(UInt8*)
          mapped = (0...10).all? { |i| bytes[i] == 0 } && bytes[10] == 0xff && bytes[11] == 0xff
          return "#{bytes[12]}.#{bytes[13]}.#{bytes[14]}.#{bytes[15]}" if mapped
          prefix = (0...8).map { |i| bytes[i].to_s(16).rjust(2, '0') }.join
          return "#{prefix}/64"
        end
        address
      end

      # 127.0.0.0/8 (also as IPv4-mapped IPv6) and ::1 exactly; the rest of
      # ::/64 is not loopback.
      def self.loopback?(address : String) : Bool
        return true if of(address).starts_with?("127.")
        v6 = uninitialized LibC::In6Addr
        return false unless LibC.inet_pton(LibC::AF_INET6, address, pointerof(v6).as(Void*)) == 1
        bytes = pointerof(v6).as(UInt8*)
        (0...15).all? { |i| bytes[i] == 0 } && bytes[15] == 1
      end
    end

    # Per-source penalties, after OpenSSH's PerSourcePenalties. A source that
    # fails to authenticate is refused at accept for a while; each further
    # offense doubles the wait, up to a cap. An offense is forgotten once the
    # source has stayed quiet for `forget` after its penalty ended.
    #
    # The table is bounded by `max_entries`: expired entries go first, and when
    # the table is still full the entries whose penalties end soonest make room
    # for the new offence, in a batch so that a full table does not cost a scan
    # per offence. Those sources were the least penalized; an attacker with
    # more addresses than the table holds can still shake some of them loose.
    class PenaltyBox
      # The share of a full table evicted at once.
      EVICT_FRACTION = 16

      private class Entry
        property offenses : Int32
        property until : Time::Instant

        def initialize(@offenses, @until)
        end
      end

      def initialize(
        @max_penalty : Time::Span = 10.minutes,
        @forget : Time::Span = 10.minutes,
        @max_entries : Int32 = 65536,
        @clock : Proc(Time::Instant) = -> { Time.instant },
      )
        @entries = Hash(String, Entry).new
        @mutex = Mutex.new
      end

      # Whether `source` (a SourceKey) is serving a penalty now.
      def penalized?(source : String) : Bool
        now = @clock.call
        @mutex.synchronize do
          entry = @entries[source]?
          !entry.nil? && now < entry.until
        end
      end

      # Records an offense: the penalty is `base` doubled once per earlier
      # offense still remembered, capped at the maximum. Returns its length.
      # With `escalating` false the offense neither counts toward the streak
      # nor doubles from it, so its wait is `base` itself: an eviction victim
      # is penalized, but arranged evictions cannot walk a source to the cap.
      def penalize(source : String, base : Time::Span, escalating : Bool = true) : Time::Span
        now = @clock.call
        @mutex.synchronize do
          entry = @entries[source]?
          entry = nil if entry && now >= entry.until + @forget
          offenses = entry ? entry.offenses : 0

          if entry.nil? && @entries.size >= @max_entries
            @entries.reject! { |_, e| now >= e.until + @forget }
            make_room if @entries.size >= @max_entries
          end

          duration = base
          if escalating
            offenses.times do
              duration *= 2
              break if duration >= @max_penalty
            end
          end
          duration = @max_penalty if duration > @max_penalty
          @entries[source] = Entry.new(escalating ? offenses + 1 : offenses, now + duration)
          duration
        end
      end

      def size : Int32
        @mutex.synchronize { @entries.size }
      end

      # Drops the 1/16 of the table (at least one entry) whose penalties end
      # first. Called with the lock held. The sort costs O(n log n) once per
      # n/16 new offences, so about 16 log n comparisons for each.
      private def make_room : Nil
        batch = {@max_entries // EVICT_FRACTION, 1}.max
        @entries.to_a.sort_by! { |_, e| e.until }.first(batch).each { |source, _| @entries.delete(source) }
      end
    end
  end
end
