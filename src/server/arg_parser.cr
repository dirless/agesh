module AgeSh
  module Server
    # The server command line, kept out of the entry point so its rules are
    # testable. `--version` and `--help` are the entry point's.
    module ArgParser
      def self.parse(args : Array(String)) : Config
        bind = nil
        port = Constants::DEFAULT_PORT
        host_key = HostKey.default_path
        ipv6 = false
        lists = {} of String => Array(String)
        {"--allow-users", "--allow-groups", "--deny-users", "--deny-groups"}.each { |name| lists[name] = [] of String }
        permit_root = true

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
          when "--ipv6"
            ipv6 = true
          when "--allow-users", "--allow-groups", "--deny-users", "--deny-groups"
            i += 1
            lists[arg].concat(name_list(arg, options[i]?))
          when "--no-root-login"
            permit_root = false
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

        access = AccessPolicy.new(lists["--allow-users"], lists["--allow-groups"],
          lists["--deny-users"], lists["--deny-groups"], permit_root)
        Config.new(bind_address(bind, ipv6), port, host_key_path: host_key, ipv6: ipv6, access: access)
      end

      # A comma-separated list of names. The option may be repeated, and the
      # lists add up. An empty list is a typo: it would silently allow nobody
      # (or, for a deny list, nobody).
      private def self.name_list(option : String, value : String?) : Array(String)
        names = Args.require_value(option, value).split(',').map(&.strip).reject(&.empty?)
        raise UsageError.new("#{option} needs at least one name") if names.empty?
        names
      end

      private def self.bind_address(bind : String?, ipv6 : Bool) : String
        return ipv6 ? "::" : "0.0.0.0" unless bind

        # Only an IPv6 address holds a colon: not an IPv4 one, not a host name.
        if !ipv6 && bind.includes?(':')
          raise UsageError.new("#{bind} is an IPv6 address: pass --ipv6 to listen on it")
        end
        bind
      end
    end
  end
end
