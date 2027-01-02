module AgeSh
  module Server
    # The key under which a source is counted: IPv4 by /32, IPv6 by a prefix
    # (48 bits by default: a typical ISP delegation is a /56 or a /48, and a
    # group narrower than the delegation would let one holder present many
    # "sources"), and an IPv4-mapped IPv6 address as the IPv4 address it
    # stands for.
    module SourceKey
      # Grouping narrower than /32 would pool whole RIR or LIR allocations
      # into one source, so one attacker's failures could refuse a large
      # slice of the IPv6 Internet at accept; /32 matches the IPv4 /32
      # grouping. /128 names a single address, which is no grouping at all.
      MIN_PREFIX =  32
      MAX_PREFIX = 127
      # A typical ISP delegation is a /56 or a /48; a group narrower than the
      # delegation would let one holder present many "sources".
      DEFAULT_PREFIX = 48

      def self.of(address : String, prefix : Int32 = DEFAULT_PREFIX) : String
        raise ArgumentError.new("IPv6 source prefix must be in #{MIN_PREFIX}..#{MAX_PREFIX}") unless MIN_PREFIX <= prefix <= MAX_PREFIX
        v6 = uninitialized LibC::In6Addr
        if LibC.inet_pton(LibC::AF_INET6, address, pointerof(v6).as(Void*)) == 1
          bytes = pointerof(v6).as(UInt8*)
          mapped = (0...10).all? { |i| bytes[i] == 0 } && bytes[10] == 0xff && bytes[11] == 0xff
          return "#{bytes[12]}.#{bytes[13]}.#{bytes[14]}.#{bytes[15]}" if mapped
          masked = UInt8[0]*16
          (0...16).each { |i| masked[i] = bytes[i] }
          full_bytes = prefix // 8
          rest = prefix % 8
          masked[full_bytes] &= (0xff_u8 << (8 - rest)) if rest > 0
          ((full_bytes + (rest > 0 ? 1 : 0))...16).each { |i| masked[i] = 0 }
          return "#{masked.map(&.to_s(16).rjust(2, '0')).join}/#{prefix}"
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
    # The table is bounded by `max_entries` and fails closed: expired entries
    # are swept away, and while the table is still full a new offense is not
    # recorded (penalize returns nil) rather than dropping an active penalty of
    # another source to make room. A source with more addresses than the table
    # holds can therefore fill it, but cannot mass-forgive the penalties it
    # holds for other sources.
    class PenaltyBox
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
        # A lower bound on the earliest expiry of any entry, so a full table
        # costs one sweep only when an entry can actually have expired. Exact
        # after every sweep; conservative in between. Nil while nothing is
        # recorded, which is never due before the first offence.
        @sweep_due = nil.as(Time::Instant?)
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
      # offense still remembered, capped at the maximum. Returns its length,
      # or nil when the table is full and the offense was not recorded: an
      # active penalty of another source is never dropped to make room. With
      # `escalating` false the offense neither counts toward the streak nor
      # doubles from it, so its wait is `base` itself, and it never shortens a
      # longer live penalty: an eviction victim is penalized, but arranged
      # evictions cannot walk a source to the cap.
      # They can still deny a login slower than the eviction grace by
      # churning many sources in base-penalty cycles; deliberate, see
      # PROTOCOL.md.
      def penalize(source : String, base : Time::Span, escalating : Bool = true) : Time::Span?
        now = @clock.call
        @mutex.synchronize do
          entry = @entries[source]?
          entry = nil if entry && now >= entry.until + @forget
          offenses = entry ? entry.offenses : 0

          if entry.nil? && @entries.size >= @max_entries
            return unless room_for_offence?(now)
          end

          duration = escalating ? escalated(base, offenses) : base
          # Never shorten a live entry: a non-escalating base penalty must not
          # cut an active escalated penalty back to base.
          expiry_at = {entry.try(&.until) || now, now + duration}.max
          @entries[source] = Entry.new(escalating ? offenses + 1 : offenses, expiry_at)
          expiry = expiry_at + @forget
          due = @sweep_due
          @sweep_due = expiry if due.nil? || expiry < due
          duration
        end
      end

      def size : Int32
        @mutex.synchronize { @entries.size }
      end

      # The penalty for `offenses` earlier offenses still remembered, `base`
      # doubled once per offense and capped at the maximum.
      private def escalated(base : Time::Span, offenses : Int32) : Time::Span
        duration = base
        offenses.times do
          duration *= 2
          break if duration >= @max_penalty
        end
        duration = @max_penalty if duration > @max_penalty
        duration
      end

      # Whether a new offence fits: sweep the expired entries when one can
      # have expired, and fail closed (false) while the table is still full.
      # Called with the lock held.
      private def room_for_offence?(now : Time::Instant) : Bool
        due = @sweep_due
        sweep(now) if due.nil? || now >= due
        @entries.size < @max_entries
      end

      # Drops the expired and forgotten entries and makes `@sweep_due` exact
      # again. Called with the lock held, only when an entry can have expired.
      private def sweep(now : Time::Instant) : Nil
        @entries.reject! { |_, e| now >= e.until + @forget }
        earliest : Time::Instant? = nil
        @entries.each_value do |e|
          expiry = e.until + @forget
          earliest = expiry if earliest.nil? || expiry < earliest
        end
        @sweep_due = earliest
      end
    end
  end
end
