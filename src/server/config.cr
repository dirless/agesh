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
      getter max_connections : Int32
      getter max_connections_per_address : Int32
      getter max_unauthenticated : Int32
      getter max_unauthenticated_per_address : Int32
      # The long-term key a client pins to recognise this server.
      getter host_key_path : String
      # Whether the server may listen on an IPv6 address.
      getter? ipv6 : Bool
      # While this file exists, sessions for non-root accounts are refused.
      getter nologin_path : String
      # Which accounts may log in at all (--allow-users and the like).
      getter access : AccessPolicy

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
      )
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

    # The two slots a connection holds until it authenticates: one of the shared
    # pre-authentication cap and one of its address's. `release` acts once, so
    # both authentication and the end of the connection can call it.
    class PreAuthSlot
      @released = Atomic(Int32).new(0)

      def initialize(@total : ConnectionLimiter, @sources : AddressLimiter, @source : String)
      end

      # Takes both slots, or neither and returns nil.
      def self.try_acquire(total : ConnectionLimiter, sources : AddressLimiter, source : String) : PreAuthSlot?
        return unless sources.try_acquire(source)
        return new(total, sources, source) if total.try_acquire
        sources.release(source)
        nil
      end

      def release : Nil
        return unless @released.swap(1) == 0
        @sources.release(@source)
        @total.release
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
