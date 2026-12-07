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

      server = begin
        TCPServer.new(config.bind_address, config.port)
      rescue ex : Socket::BindError | Socket::Addrinfo::Error
        STDERR.puts "Error: cannot listen on #{config.bind_address}:#{config.port}: #{ex.message}"
        LibC.exit(1)
      end

      Logger.info("Listening on #{config.bind_address}:#{config.port}")

      limiter = Server::ConnectionLimiter.new(config.max_connections)

      loop do
        client = server.accept
        # Records are written whole, so Nagle only ever holds back a small
        # control record (a resize, an exit code) behind an unacknowledged one.
        client.tcp_nodelay = true
        client_addr = client.remote_address

        unless limiter.try_acquire
          Logger.warn("Refusing connection from #{client_addr}: #{config.max_connections} connections already open")
          client.close rescue nil
          next
        end

        Logger.info("New connection from #{client_addr}")

        spawn do
          # A peer that stops talking mid-handshake would otherwise hold a fiber
          # and an fd for as long as it likes; the connection clears this once
          # the session is up, so an idle session is never timed out.
          client.read_timeout = config.protocol_timeout
          conn = AgeSh::Server::Connection.new(client, config)
          conn.run
          Logger.info("Connection closed from #{client_addr}")
        rescue ex
          Logger.error("Connection handler error: #{ex.message}")
          client.close rescue nil
        ensure
          limiter.release
        end
      end
    end

    private def self.parse_args(args : Array(String)) : Server::Config
      bind = "0.0.0.0"
      port = Constants::DEFAULT_PORT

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

      Server::Config.new(bind, port)
    end

    private def self.print_help(io : IO) : Nil
      io.puts <<-HELP
        agesh-server - AGE-encrypted terminal server

        Usage:
          agesh-server [options] [-- bind-address]

        Options:
          -b, --bind ADDR  Bind address (default: 0.0.0.0)
          -p, --port PORT  Listen port (default: #{Constants::DEFAULT_PORT})
          -v, --version    Show version
          -h, --help       Show this help

        Configuration:
          Users place AGE public keys in ~/.age/authorized_keys
          One age1... key per line, # comments supported
        HELP
    end
  end
end

AgeSh::ServerCLI.run(ARGV)
