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

      getter bind_address : String
      getter port : Int32
      getter protocol_timeout : Time::Span
      getter protocol_deadline : Time::Span
      getter max_connections : Int32
      getter max_connections_per_address : Int32
      # The long-term key a client pins to recognise this server.
      getter host_key_path : String

      def initialize(
        @bind_address : String = "0.0.0.0",
        @port : Int32 = Constants::DEFAULT_PORT,
        @protocol_timeout : Time::Span = PROTOCOL_TIMEOUT,
        @protocol_deadline : Time::Span = PROTOCOL_DEADLINE,
        @max_connections : Int32 = MAX_CONNECTIONS,
        @max_connections_per_address : Int32 = MAX_CONNECTIONS_PER_ADDRESS,
        @host_key_path : String = HostKey.default_path,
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
