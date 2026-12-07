module AgeSh
  module Server
    struct Config
      # How long a peer may take to finish one pre-session protocol phase. The
      # connection clears it once the data channel starts, so it never bounds an
      # idle session.
      PROTOCOL_TIMEOUT = 30.seconds

      # How many connections may be served at the same time. Each one holds a
      # fiber and an fd, so an unbounded accept loop is a cheap denial of
      # service.
      MAX_CONNECTIONS = 64

      getter bind_address : String
      getter port : Int32
      getter protocol_timeout : Time::Span
      getter max_connections : Int32

      def initialize(
        @bind_address : String = "0.0.0.0",
        @port : Int32 = Constants::DEFAULT_PORT,
        @protocol_timeout : Time::Span = PROTOCOL_TIMEOUT,
        @max_connections : Int32 = MAX_CONNECTIONS,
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
  end
end
