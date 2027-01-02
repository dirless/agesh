module AgeSh
  module Server
    # The accept loop over an already listening socket: applies the connection
    # limits and runs each connection in its own fiber.
    class Listener
      # How long the loop waits after a failed accept. The wait doubles while
      # accept keeps failing, so a lasting condition such as fd exhaustion costs
      # one attempt a second rather than a spinning core.
      MIN_BACKOFF = 10.milliseconds
      MAX_BACKOFF = 1.second

      # TCP keepalive on accepted sockets. A client that vanishes without a FIN
      # or RST would otherwise hold its session slot for as long as the session
      # is idle. A quiet peer is probed after KEEPALIVE_IDLE seconds and given up
      # after KEEPALIVE_COUNT unanswered probes, KEEPALIVE_INTERVAL seconds
      # apart: two minutes in all. A live but idle client's kernel answers the
      # probes, so it is never cut off.
      KEEPALIVE_IDLE     = 60
      KEEPALIVE_INTERVAL = 10
      KEEPALIVE_COUNT    =  6

      # The listening socket for `config`. Without `ipv6?` a host name is resolved
      # to IPv4 only. On "::" the system's `net.ipv6.bindv6only` decides whether
      # IPv4 clients are accepted too; its default on Linux is that they are.
      def self.listen(config : Config) : TCPServer
        host = config.bind_address
        unless config.ipv6?
          host = Socket::Addrinfo.tcp(host, config.port, Socket::Family::INET).first.ip_address.address
        end
        TCPServer.new(host, config.port)
      end

      # How many times accept has failed, for tests and diagnostics.
      getter accept_failures = 0

      # `key_paths` is handed to every `Connection`.
      def initialize(
        @server : TCPServer,
        @config : Config,
        @host_key : HostKey::Key,
        @key_paths : Proc(String, {String, LibC::UidT}?)? = nil,
        @clock : Proc(Time::Instant) = -> { Time.instant },
      )
        @limiter = ConnectionLimiter.new(@config.max_connections)
        @address_limiter = AddressLimiter.new(@config.max_connections_per_address)
        @preauth = PreAuthPool.new(@config.max_unauthenticated, @config.max_unauthenticated_per_address, @clock)

        # One sweeper for the whole listener. Its per-connection deadline used to
        # be a sleeper fiber per connection, which a peer that connects and drops
        # could accumulate at will: those sleepers outlived the connections and
        # kept them (and their sockets) reachable.
        @penalties = PenaltyBox.new(@config.penalty_max, @config.penalty_forget, @config.penalty_max_entries, @clock)
        @refusal_log = LogThrottle.new(@config.log_interval, clock: @clock)
        # The per-connection and per-auth-attempt lines, rate-limited per reason
        # (and per source for auth attempts) like the refusal lines, so a peer
        # churning failed handshakes costs a bounded number of lines per
        # interval instead of one per connection.
        @connection_log = LogThrottle.new(@config.log_interval, clock: @clock)
        @watchdog = PreSessionWatchdog.new(@config.preauth_deadline, expiry_log: @connection_log)
      end

      # Serves until the listening socket is closed. No single failure ends it.
      def run : Nil
        spawn @watchdog.run
        backoff = MIN_BACKOFF

        loop do
          begin
            client = @server.accept?
          rescue ex
            break if @server.closed?
            @accept_failures += 1
            log_connection_line("accept-failed", "Accept failed: #{ex.message}", :error)
            sleep backoff
            backoff = {backoff * 2, MAX_BACKOFF}.min
            next
          end

          break unless client
          backoff = MIN_BACKOFF
          admit(client)
        end
      end

      # Applies the limits to one accepted client and hands it to its own fiber.
      # A failure here costs that client only: a peer that has already reset its
      # connection makes `remote_address` raise, for one.
      private def admit(client : TCPSocket) : Nil
        # The address is read first, so that a failure after it can name it.
        client_addr = client.remote_address
        raw_address = client_addr.address
        address = SourceKey.of(raw_address, @config.source_ipv6_prefix)
        exempt = !@config.penalize_loopback? && SourceKey.loopback?(raw_address)

        if @penalties.penalized?(address)
          refuse(client, client_addr, "penalized", "source #{address} is penalized after failed attempts")
          return
        end

        # Records are written whole, so Nagle only ever holds back a small
        # control record (a resize, an exit code) behind an unacknowledged one.
        client.tcp_nodelay = true
        client.keepalive = true
        client.tcp_keepalive_idle = KEEPALIVE_IDLE
        client.tcp_keepalive_interval = KEEPALIVE_INTERVAL
        client.tcp_keepalive_count = KEEPALIVE_COUNT

        return unless preauth = take_slots(client, client_addr, address, exempt)

        # The slots are the connection fiber's to release once it exists, and
        # this method's until then.
        begin
          log_connection_line("new-connection", "New connection from #{client_addr}")
          watch_connection(client, client_addr.to_s, address, preauth, exempt: exempt)
        rescue ex
          @preauth.release(preauth)
          @address_limiter.release(address)
          @limiter.release
          raise ex
        end
      rescue ex
        from = client_addr ? " from #{client_addr}" : ""
        log_connection_line("dropped-connection", "Dropping connection#{from}: #{ex.message}", :warn)
        client.close rescue nil
      end

      # Takes the overall, per-address and pre-authentication slots for a client,
      # or refuses it, gives back what it took and returns nil.
      private def take_slots(client : TCPSocket, client_addr : Socket::IPAddress, address : String, exempt : Bool) : PreAuthSlot?
        # Without a free slot the newcomer may still displace a connection that
        # has not authenticated, and take over its slot.
        full = !@limiter.try_acquire
        if full && @preauth.size == 0
          refuse(client, client_addr, "max", "#{@config.max_connections} connections already open")
          return
        end

        unless @address_limiter.try_acquire(address)
          @limiter.release unless full
          refuse(client, client_addr, "per-address", "#{@config.max_connections_per_address} connections from #{address} already open")
          return
        end

        # A full pool does not refuse the newcomer: it evicts the oldest
        # connection of the heaviest source, so one silent peer cannot lock
        # out honest logins; a group of sources churning arranged evictions
        # can still deny a login slower than the grace (PROTOCOL.md). Only a
        # source over its own share is refused.
        unless admitted = @preauth.admit(address, client, full)
          @address_limiter.release(address)
          @limiter.release unless full
          refuse(client, client_addr, "preauth", "#{@config.max_unauthenticated_per_address} unauthenticated connections from #{address} already open")
          return
        end
        preauth, victim = admitted
        evict(victim, address) if victim
        if victim && victim.forgiven? && !exempt
          penalize(address, nil, escalating: false)
        end
        preauth
      end

      # Closes the socket of an evicted connection, which ends its fiber. Its
      # slot already went to the newcomer.
      private def evict(victim : PreAuthSlot, newcomer : String) : Nil
        age = (@clock.call - victim.started).total_seconds.round(1)
        if line = @refusal_log.line("evict", "Evicting an unauthenticated connection from #{victim.source} (open #{age}s) for one from #{newcomer}: #{@config.max_unauthenticated} unauthenticated connections open", forensic: true)
          Logger.warn(line)
        end
        victim.socket.try(&.close) rescue nil
      end

      # Closes a refused client. The warning is rate-limited per reason, so a
      # flood of refused connections costs one line per interval, with a count.
      private def refuse(client : TCPSocket, client_addr : Socket::IPAddress, reason : String, detail : String) : Nil
        if line = @refusal_log.line(reason, "Refusing connection from #{client_addr}: #{detail}", forensic: true)
          Logger.warn(line)
        end
        client.close rescue nil
      end

      # Writes a per-connection line unless `key` was logged within the
      # interval; the line that gets through says how many similar ones were
      # swallowed. `level` picks the log level, as in `Logger`.
      private def log_connection_line(key : String, message : String, level : Symbol = :info) : Nil
        return unless line = @connection_log.line(key, message, forensic: true)
        case level
        when :warn
          Logger.warn(line)
        when :error
          Logger.error(line)
        else
          Logger.info(line)
        end
      end

      # A connection that ended without authenticating costs its source a
      # penalty: the longer one if it ran into the read timeout or the
      # deadline, the shorter one for any other failure (malformed messages, a
      # bad proof, an unauthorized key, or a drop before finishing; a bare
      # connect-and-close is not told apart, its first penalty is only the
      # short one). An eviction victim gets the base penalty without the
      # doubling streak, so arranged evictions cannot escalate a chosen source
      # to the cap.
      private def penalize(source : String, started : Time::Instant?, escalating : Bool = true) : Nil
        elapsed = @clock.call - (started || @clock.call)
        timed_out = elapsed >= {@config.preauth_timeout, @config.preauth_deadline}.min
        base = timed_out ? @config.penalty_timeout : @config.penalty_auth_failure
        return unless base > Time::Span.zero
        if duration = @penalties.penalize(source, base, escalating: escalating)
          log_connection_line("penalize", "Penalizing #{source} for #{duration.total_seconds.to_i}s")
        end
      end

      # Charges the source of a policy-refused connection the penalty an
      # unauthenticated failure would: the connection authenticated, so without
      # this a policy-denied key holder could cycle refused connections with no
      # backoff at all. The refusal is the offence, doubling per repeat, and an
      # exempt (loopback) source pays nothing, as elsewhere.
      private def penalize_policy_refusal(address : String, started : Time::Instant, preauth : PreAuthSlot, exempt : Bool) : Nil
        return if exempt
        penalize(address, started, escalating: !preauth.evicted?)
      end

      # Runs one connection in its own fiber, with the pre-session deadline.
      private def watch_connection(client : TCPSocket, label : String, address : String, preauth : PreAuthSlot, exempt : Bool = false) : Nil
        spawn do
          authenticated = false
          started = @clock.call
          conn = Connection.new(client, @config, @host_key, @key_paths, -> {
            authenticated = true
            @preauth.release(preauth)
            # Past authentication a human may be involved (a slow setup), so the
            # longer limits apply from here, counted from the connection's start.
            client.read_timeout = @config.protocol_timeout
            @watchdog.rearm(client, @config.protocol_deadline)
          }, peer: label, source: address, error_log: @connection_log, attempt_log: @connection_log,
            on_policy_refusal: -> { penalize_policy_refusal(address, started, preauth, exempt) })

          # A peer that stops talking mid-handshake would otherwise hold a fiber
          # and an fd for as long as it likes; the connection clears this once
          # the session is up, so an idle session is never timed out.
          client.read_timeout = @config.preauth_timeout

          # A per-read timeout alone never fires on a peer that trickles a byte
          # just under it, so the whole pre-session phase gets an absolute
          # deadline as well. Once the session is up the watchdog does nothing.
          @watchdog.watch(conn, client, label)

          conn.run
          log_connection_line("connection-closed", "Connection closed from #{label}")
          penalize(address, started, escalating: !preauth.evicted?) unless authenticated || exempt || preauth.forgiven?
        rescue ex
          log_connection_line("handler-error", "Connection handler error from #{label}: #{Sanitize.text(ex.message || "")}", :error)
          penalize(address, started, escalating: !preauth.evicted?) unless authenticated || exempt || preauth.forgiven?
          client.close rescue nil
        ensure
          # Deregistering here is what keeps the watchdog's list bounded by the
          # connections in flight instead of the connections ever accepted.
          @watchdog.unwatch(conn) if conn
          @preauth.release(preauth)
          @address_limiter.release(address)
          @limiter.release unless preauth.handed_over?
        end
      end
    end
  end
end
