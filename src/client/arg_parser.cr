module AgeSh
  module Client
    # The client's command line, kept out of the binary entry point.
    #
    # `src/cli/client.cr` is both the library and the program: its last line
    # runs the CLI. Parsing lives here so the rules can be exercised without a
    # host to connect to, the way `CopyCLI.parse_tunnel_args` and the helpers in
    # `AgeSh::Args` already are.
    module ArgParser
      # Parses a whole command line into a `Config`. Raises `UsageError` instead
      # of exiting, so the caller prints the usage text and exits.
      def self.parse(args : Array(String)) : Config
        host = ""
        port = Constants::DEFAULT_PORT
        identity = File.expand_path(Constants::DEFAULT_IDENTITY_FILE, home: true)
        known_hosts = KnownHosts.default_path
        strict = Connect.strict_from_env?
        # Only missed when the host argument does not name a user either.
        username = ENV["USER"]? || ""

        options, positionals = ::AgeSh::Args.split_end_of_options(args)

        # Only one operand is a host. Any further one is a typo or an argument
        # a wrapper appended, and silently connecting to the last one would go
        # somewhere the user did not ask for.
        host_supplied = false
        i = 0
        while i < options.size
          arg = options[i]
          if arg == "--strict-host-keys"
            strict = true
          elsif arg.starts_with?("-")
            i, port, identity, known_hosts = consume_option(options, i, port, identity, known_hosts)
          else
            raise UsageError.new("unexpected argument: #{arg}") if host_supplied
            username, host, port = parse_host_arg(arg, username, port)
            host_supplied = true
          end
          i += 1
        end

        # Everything after a bare "--" is a host, even when it starts with "-".
        unless positionals.empty?
          if host_supplied
            raise UsageError.new("unexpected argument: #{positionals[0]}")
          end
          raise UsageError.new("unexpected argument: #{positionals[1]}") if positionals.size > 1
          username, host, port = parse_host_arg(positionals[0], username, port)
        end

        raise UsageError.new("no host specified") if host.empty?
        raise UsageError.new("cannot determine username (USER not set); specify user@host explicitly") if username.empty?

        Config.new(host, port, username, identity, known_hosts, strict)
      end

      # Handle one "-x" option, returning the index of its last consumed token
      # plus the possibly updated port, identity and known_hosts path.
      private def self.consume_option(
        args : Array(String),
        index : Int32,
        port : Int32,
        identity : String,
        known_hosts : String,
      ) : {Int32, Int32, String, String}
        arg = args[index]
        case arg
        when "-p", "--port"
          index += 1
          port = ::AgeSh::Args.require_port(arg, args[index]?)
        when "-i", "--identity"
          index += 1
          identity = ::AgeSh::Args.require_value(arg, args[index]?)
        when "-H", "--known-hosts"
          index += 1
          known_hosts = ::AgeSh::Args.require_value(arg, args[index]?)
        else
          raise UsageError.new("Unknown option: #{arg}")
        end
        {index, port, identity, known_hosts}
      end

      # Split a positional "[user@]host[:port]" argument. The user separator only
      # counts before the first ':', and a bracketed IPv6 host is unwrapped, so a
      # bare literal such as "::1" keeps all of its colons. A suffix that is not a
      # usable port is a usage error: the default port is never silently used.
      def self.parse_host_arg(arg : String, username : String, port : Int32) : {String, String, Int32}
        split = Address.split(arg)
        host_port = port
        if remainder = split.remainder
          host_port = ::AgeSh::Args.parse_port(remainder) ||
                      raise UsageError.new("invalid port in #{arg.inspect} (expected #{::AgeSh::Args::MIN_PORT}..#{::AgeSh::Args::MAX_PORT})")
        end
        {split.username || username, split.host, host_port}
      end
    end
  end
end
