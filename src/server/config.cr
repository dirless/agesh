module AgeSh
  module Server
    struct Config
      # How long one read may take while the pre-session protocol runs. The
      # connection clears it once the data channel starts, so it never bounds an
      # idle session.
      PROTOCOL_TIMEOUT = 30.seconds

      # How long a connection may take to reach the data channel. A per-read
      # timeout alone is not enough: a peer that trickles one byte just under the
      # timeout never trips it and holds its slot forever.
      PROTOCOL_DEADLINE = 120.seconds

      # The same two limits for the phase before authentication. Nothing in it
      # waits for a human (the client needs five round trips: version, key
      # exchange, host challenge, auth request and auth response), so it gets
      # far less time than the rest: a silent peer must not hold an
      # unauthenticated slot for long. Authenticating switches to the limits
      # above.
      PREAUTH_TIMEOUT  = 10.seconds
      PREAUTH_DEADLINE = 15.seconds

      # How many connections may be served at the same time. Each one holds a
      # fiber and an fd, so an unbounded accept loop is a cheap denial of
      # service.
      MAX_CONNECTIONS = 64

      # How many of those slots one source address may take. Without it a single
      # peer can open every slot and lock everyone else out.
      MAX_CONNECTIONS_PER_ADDRESS = 8

      # How many of the global slots connections that have not authenticated yet
      # may take between them. The rest stay out of reach of a peer with no key.
      MAX_UNAUTHENTICATED = 32

      # The share of those one source address may take. It takes 11 addresses to fill the
      # cap above; an honest client only occupies a slot while it authenticates.
      MAX_UNAUTHENTICATED_PER_ADDRESS = 3

      # How an IPv6 address is grouped into a source: by its first bits. The
      # default covers a typical ISP delegation (/56 at home, /48 at business);
      # a narrower group would let one holder of a /56 or /48 present many
      # independent sources and defeat the per-source limits and the penalty
      # box. See SourceKey.
      SOURCE_IPV6_PREFIX = SourceKey::DEFAULT_PREFIX

      # Per-source penalties (see PenaltyBox): the first penalty for a failed
      # authentication and for a connection that timed out, doubling per
      # repeat up to the cap; how long a quiet source is remembered; the table
      # size; and the interval of rate-limited refusal log lines.
      PENALTY_AUTH_FAILURE = 5.seconds
      PENALTY_TIMEOUT      = 30.seconds
      PENALTY_MAX          = 10.minutes
      PENALTY_FORGET       = 10.minutes
      PENALTY_MAX_ENTRIES  = 65536
      LOG_INTERVAL         = 60.seconds

      getter penalty_auth_failure : Time::Span
      getter penalty_timeout : Time::Span
      getter penalty_max : Time::Span
      getter penalty_forget : Time::Span
      getter penalty_max_entries : Int32
      getter log_interval : Time::Span
      # Loopback sources are exempt from penalties unless this is set.
      getter? penalize_loopback : Bool

      getter bind_address : String
      getter port : Int32
      getter protocol_timeout : Time::Span
      getter protocol_deadline : Time::Span
      getter preauth_timeout : Time::Span
      getter preauth_deadline : Time::Span
      getter max_connections : Int32
      getter max_connections_per_address : Int32
      getter max_unauthenticated : Int32
      getter max_unauthenticated_per_address : Int32
      # The first bits of an IPv6 address that identify a source (SourceKey).
      getter source_ipv6_prefix : Int32
      # The long-term key a client pins to recognise this server.
      getter host_key_path : String
      # Whether the server may listen on an IPv6 address.
      getter? ipv6 : Bool
      # While this file exists, sessions for non-root accounts are refused.
      getter nologin_path : String
      # Which accounts may log in at all (--allow-users and the like).
      getter access : AccessPolicy
      # The shortest time between two rekey requests of a session. There is no
      # option for it; specs shorten it.
      getter rekey_min_gap : Time::Span

      def initialize(
        @bind_address : String = "0.0.0.0",
        @port : Int32 = Constants::DEFAULT_PORT,
        @protocol_timeout : Time::Span = PROTOCOL_TIMEOUT,
        @protocol_deadline : Time::Span = PROTOCOL_DEADLINE,
        @max_connections : Int32 = MAX_CONNECTIONS,
        @max_connections_per_address : Int32 = MAX_CONNECTIONS_PER_ADDRESS,
        @host_key_path : String = HostKey.default_path,
        @max_unauthenticated : Int32 = MAX_UNAUTHENTICATED,
        @max_unauthenticated_per_address : Int32 = MAX_UNAUTHENTICATED_PER_ADDRESS,
        @source_ipv6_prefix : Int32 = SOURCE_IPV6_PREFIX,
        @ipv6 : Bool = false,
        @nologin_path : String = AccountPolicy::NOLOGIN_PATH,
        @penalty_auth_failure : Time::Span = PENALTY_AUTH_FAILURE,
        @penalty_timeout : Time::Span = PENALTY_TIMEOUT,
        @penalty_max : Time::Span = PENALTY_MAX,
        @penalty_forget : Time::Span = PENALTY_FORGET,
        @penalty_max_entries : Int32 = PENALTY_MAX_ENTRIES,
        @log_interval : Time::Span = LOG_INTERVAL,
        @penalize_loopback : Bool = false,
        @access : AccessPolicy = AccessPolicy.new,
        @preauth_timeout : Time::Span = PREAUTH_TIMEOUT,
        @preauth_deadline : Time::Span = PREAUTH_DEADLINE,
        @rekey_min_gap : Time::Span = Rekey::SERVER_MIN_GAP,
      )
        unless SourceKey::MIN_PREFIX <= @source_ipv6_prefix <= SourceKey::MAX_PREFIX
          raise ArgumentError.new("IPv6 source prefix must be in #{SourceKey::MIN_PREFIX}..#{SourceKey::MAX_PREFIX}")
        end
      end
    end

    # Caps how many connections are served at once. A slot is a token in a
    # buffered channel, so taking one neither blocks nor spins, and a release
    # can come from any fiber.
    class ConnectionLimiter
      def initialize(limit : Int32 = Config::MAX_CONNECTIONS)
        raise ArgumentError.new("connection limit must be positive") unless limit > 0
        @slots = Channel(Nil).new(limit)
        limit.times { @slots.send(nil) }
      end

      # Takes a slot if one is free, without waiting. False means the peer
      # should be refused rather than queued.
      def try_acquire : Bool
        select
        when @slots.receive
          true
        else
          false
        end
      end

      # Returns a slot taken by `try_acquire`.
      def release : Nil
        @slots.send(nil)
      end
    end

    # One connection's place among the unauthenticated ones, until it
    # authenticates, ends or is evicted. Only the pool changes its state.
    class PreAuthSlot
      getter source : String
      getter started : Time::Instant
      getter socket : TCPSocket?
      @held = true
      @evicted = Atomic(Int32).new(0)
      @forgiven = Atomic(Int32).new(0)
      @handed_over = Atomic(Int32).new(0)

      def initialize(@source : String, @started : Time::Instant, @socket : TCPSocket? = nil)
      end

      # True once the pool took the slot away to make room for a newcomer.
      def evicted? : Bool
        @evicted.get == 1
      end

      # True for an evicted connection that was too young to be blamed: an
      # honest client caught in a flood may retry at once.
      def forgiven? : Bool
        @forgiven.get == 1
      end

      # True when the newcomer also took over this connection's overall slot, so
      # this one no longer has it to release.
      def handed_over? : Bool
        @handed_over.get == 1
      end

      protected def hand_over : Nil
        @handed_over.set(1)
      end

      protected def held? : Bool
        @held
      end

      protected def drop : Nil
        @held = false
      end

      protected def evict(forgive : Bool) : Nil
        @held = false
        @forgiven.set(1) if forgive
        @evicted.set(1)
      end
    end

    # The connections that have not authenticated yet, bounded in total and per
    # source. When it is full, a newcomer takes the place of the oldest
    # connection of the source holding the most slots (the oldest overall on a
    # tie): an honest login lasts a fraction of a second and is almost never the
    # oldest, while peers that connect and stay silent are. Counting and
    # eviction happen under one lock, and the victim's slot passes to the
    # newcomer in the same step, so the limits are never exceeded.
    class PreAuthPool
      # An evicted connection younger than this is not penalized.
      GRACE = 2.seconds

      def initialize(
        @limit : Int32 = Config::MAX_UNAUTHENTICATED,
        @per_source : Int32 = Config::MAX_UNAUTHENTICATED_PER_ADDRESS,
        @clock : Proc(Time::Instant) = -> { Time.instant },
      )
        raise ArgumentError.new("pre-authentication limit must be positive") unless @limit > 0 && @per_source > 0
        @entries = [] of PreAuthSlot # oldest first
        @counts = Hash(String, Int32).new(0)
        @mutex = Mutex.new
      end

      # A slot for a new connection from `source`, and the connection it
      # displaced (already marked evicted; the caller closes its socket).
      # Nil when the source already holds its share.
      #
      # `full` says that no overall slot was free for the newcomer. It then takes
      # over the one of its victim, and is refused if there is nobody to evict:
      # silent peers must not lock logins out of a server that is merely busy.
      def admit(source : String, socket : TCPSocket? = nil, full : Bool = false) : {PreAuthSlot, PreAuthSlot?}?
        now = @clock.call
        @mutex.synchronize do
          return if @counts[source] >= @per_source
          return if full && @entries.empty?
          slot = PreAuthSlot.new(source, now, socket)
          victim = full || @entries.size >= @limit ? take_victim(now) : nil
          victim.hand_over if full && victim
          @entries << slot
          @counts[source] += 1
          {slot, victim}
        end
      end

      # Ends `slot`'s claim, whether it authenticated or ended. Acts once; a
      # slot that was evicted has nothing left to give back.
      def release(slot : PreAuthSlot) : Nil
        @mutex.synchronize do
          return unless slot.held?
          slot.drop
          forget(slot)
        end
      end

      def size : Int32
        @mutex.synchronize { @entries.size }
      end

      def count(source : String) : Int32
        @mutex.synchronize { @counts[source]? || 0 }
      end

      # Called with the lock held and the pool full.
      private def take_victim(now : Time::Instant) : PreAuthSlot
        most = @counts.each_value.max
        # Oldest first, so the first slot of a source with the most is the
        # oldest of it, and the first such source is the oldest overall.
        victim = @entries.find! { |entry| @counts[entry.source] == most }
        victim.evict(now - victim.started < GRACE)
        forget(victim)
        victim
      end

      private def forget(slot : PreAuthSlot) : Nil
        @entries.delete_at(@entries.index!(&.same?(slot)))
        if (@counts[slot.source]? || 0) <= 1
          @counts.delete(slot.source)
        else
          @counts[slot.source] -= 1
        end
      end
    end

    # Caps how many connections one source address may hold at once, so a single
    # peer cannot take every global slot. Counts are dropped when they reach
    # zero, so the table stays bounded by the number of live connections.
    class AddressLimiter
      def initialize(@limit : Int32 = Config::MAX_CONNECTIONS_PER_ADDRESS)
        raise ArgumentError.new("per-address connection limit must be positive") unless @limit > 0
        @counts = Hash(String, Int32).new(0)
        @mutex = Mutex.new
      end

      # Counts a new connection from `address`, or returns false when that
      # address already holds its allowance.
      def try_acquire(address : String) : Bool
        @mutex.synchronize do
          current = @counts[address]
          return false if current >= @limit
          @counts[address] = current + 1
          true
        end
      end

      # Drops one connection counted against `address`.
      def release(address : String) : Nil
        @mutex.synchronize do
          count = @counts[address]?
          return unless count
          if count <= 1
            @counts.delete(address)
          else
            @counts[address] = count - 1
          end
        end
      end

      # Live count for `address`, for tests and diagnostics.
      def count(address : String) : Int32
        @mutex.synchronize { @counts[address] }
      end
    end
  end
end
