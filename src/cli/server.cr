require "../agesh"
require "socket"

module AgeSh
  module ServerCLI
    def self.run(args : Array(String)) : Nil
      # Only a leading flag belongs to this program: later ones are operands.
      case args[0]?
      when "-v", "--version"
        puts "agesh-server v#{Constants::VERSION}"
        return
      when "-h", "--help"
        print_help(STDOUT)
        return
      end

      config = begin
        parse_args(args)
      rescue ex : UsageError
        STDERR.puts "Error: #{ex.message}"
        print_help(STDERR)
        LibC.exit(1)
      end

      Logger.info("agesh-server v#{Constants::VERSION} starting on #{config.bind_address}:#{config.port}")

      # The host key is what a client pins to tell this server from an impostor,
      # so it is loaded (or created) before the port is opened and a failure to
      # do so is fatal: serving without it would authenticate nothing.
      host_key = begin
        Server::HostKey.load_or_generate(config.host_key_path)
      rescue ex : Error
        STDERR.puts "Error: #{ex.message}"
        LibC.exit(1)
      end
      Logger.info("Host key: #{host_key.public_key}")

      server = begin
        TCPServer.new(config.bind_address, config.port)
      rescue ex : Socket::BindError | Socket::Addrinfo::Error
        STDERR.puts "Error: cannot listen on #{config.bind_address}:#{config.port}: #{ex.message}"
        LibC.exit(1)
      end

      Logger.info("Listening on #{config.bind_address}:#{config.port}")

      serve(server, config, host_key)
    end

    # The accept loop. `server` is already listening and `host_key` already
    # loaded, so a failure here is a per-connection one and never takes the
    # listener down.
    private def self.serve(server : TCPServer, config : Server::Config, host_key : Server::HostKey::Key) : Nil
      limiter = Server::ConnectionLimiter.new(config.max_connections)
      address_limiter = Server::AddressLimiter.new(config.max_connections_per_address)

      # One sweeper for the whole listener. Its per-connection deadline used to
      # be a sleeper fiber per connection, which a peer that connects and drops
      # could accumulate at will: those sleepers outlived the connections and
      # kept them (and their sockets) reachable.
      watchdog = Server::PreSessionWatchdog.new(config.protocol_deadline)
      spawn watchdog.run

      loop do
        client = server.accept
        # Records are written whole, so Nagle only ever holds back a small
        # control record (a resize, an exit code) behind an unacknowledged one.
        client.tcp_nodelay = true
        client_addr = client.remote_address
        address = client_addr.address

        unless limiter.try_acquire
          Logger.warn("Refusing connection from #{client_addr}: #{config.max_connections} connections already open")
          client.close rescue nil
          next
        end

        unless address_limiter.try_acquire(address)
          Logger.warn("Refusing connection from #{client_addr}: #{config.max_connections_per_address} connections from #{address} already open")
          client.close rescue nil
          limiter.release
          next
        end

        Logger.info("New connection from #{client_addr}")
        watch_connection(client, client_addr.to_s, address, config, host_key, limiter, address_limiter, watchdog)
      end
    end

    # Runs one connection in its own fiber, with the pre-session deadline.
    private def self.watch_connection(
      client : TCPSocket,
      label : String,
      address : String,
      config : Server::Config,
      host_key : Server::HostKey::Key,
      limiter : Server::ConnectionLimiter,
      address_limiter : Server::AddressLimiter,
      watchdog : Server::PreSessionWatchdog,
    ) : Nil
      spawn do
        conn = AgeSh::Server::Connection.new(client, config, host_key)

        # A peer that stops talking mid-handshake would otherwise hold a fiber
        # and an fd for as long as it likes; the connection clears this once
        # the session is up, so an idle session is never timed out.
        client.read_timeout = config.protocol_timeout

        # A per-read timeout alone never fires on a peer that trickles a byte
        # just under it, so the whole pre-session phase gets an absolute
        # deadline as well. Once the session is up the watchdog does nothing.
        watchdog.watch(conn, client, label)

        conn.run
        Logger.info("Connection closed from #{label}")
      rescue ex
        Logger.error("Connection handler error: #{ex.message}")
        client.close rescue nil
      ensure
        # Deregistering here is what keeps the watchdog's list bounded by the
        # connections in flight instead of the connections ever accepted.
        watchdog.unwatch(conn) if conn
        address_limiter.release(address)
        limiter.release
      end
    end

    private def self.parse_args(args : Array(String)) : Server::Config
      bind = "0.0.0.0"
      port = Constants::DEFAULT_PORT
      host_key = Server::HostKey.default_path

      options, positionals = Args.split_end_of_options(args)

      i = 0
      while i < options.size
        arg = options[i]
        case arg
        when "-b", "--bind"
          i += 1
          bind = Args.require_value(arg, options[i]?)
        when "-p", "--port"
          i += 1
          port = Args.require_port(arg, options[i]?)
        when "-k", "--host-key"
          i += 1
          host_key = Args.require_value(arg, options[i]?)
        else
          raise UsageError.new("Unknown option: #{arg}")
        end
        i += 1
      end

      # Everything after a bare "--" is positional; the only one a server takes
      # is a bind address that starts with "-".
      unless positionals.empty?
        raise UsageError.new("unexpected argument: #{positionals[0]}") if positionals.size > 1
        bind = positionals[0]
      end

      Server::Config.new(bind, port, host_key_path: host_key)
    end

    private def self.print_help(io : IO) : Nil
      io.puts <<-HELP
        agesh-server - AGE-encrypted terminal server

        Usage:
          agesh-server [options] [-- bind-address]

        Options:
          -b, --bind ADDR      Bind address (default: 0.0.0.0)
          -p, --port PORT      Listen port (default: #{Constants::DEFAULT_PORT})
          -k, --host-key FILE  Long-term host key (default: ~/.age/host_key)
          -v, --version        Show version
          -h, --help           Show this help

        Configuration:
          Users place AGE public keys in ~/.age/authorized_keys
          One age1... key per line, # comments supported

          The host key is generated on first start. Clients pin its public
          half in ~/.age/known_hosts and refuse a server that presents a
          different one.
        HELP
    end
  end
end

AgeSh::ServerCLI.run(ARGV)
