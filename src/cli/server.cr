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

      Server::Listener.new(server, config, host_key).run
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
