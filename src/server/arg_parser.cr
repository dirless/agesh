module AgeSh
  module Server
    # The server command line, kept out of the entry point so its rules are
    # testable. `--version` and `--help` are the entry point's.
    module ArgParser
      # What the command line asks for: the settings to serve with, and whether
      # to only check them (`-t`).
      record Command, config : Config, check_only : Bool

      def self.parse(args : Array(String)) : Config
        parse_command(args).config
      end

      # Flags are read first, then the config file named by `-c`, and the two
      # are merged: a flag overrides the file's value for the same setting. A
      # list flag replaces the file's list rather than adding to it, so the
      # command line says exactly who is allowed or denied; repeats of the same
      # flag still add up. `--ipv6` and `--no-root-login` can only turn a
      # setting on, so a file that sets `ipv6` or denies root cannot be undone
      # from the command line.
      def self.parse_command(args : Array(String)) : Command
        options, positionals = Args.split_end_of_options(args)
        flags = Flags.new
        i = 0
        while i < options.size
          arg = options[i]
          if VALUE_OPTIONS.includes?(arg)
            flags.set(arg, options[i + 1]?)
            i += 2
          else
            flags.switch(arg)
            i += 1
          end
        end

        # Everything after a bare "--" is positional; the only one a server takes
        # is a bind address that starts with "-".
        unless positionals.empty?
          raise UsageError.new("unexpected argument: #{positionals[0]}") if positionals.size > 1
          flags.bind = positionals[0]
        end

        file = (path = flags.config_path) ? ConfigFile.load(path) : ConfigFile::Settings.new
        Command.new(merge(flags, file), flags.check_only?)
      end

      private VALUE_OPTIONS = {"-b", "--bind", "-p", "--port", "-k", "--host-key", "-c", "--config",
                               "--allow-users", "--allow-groups", "--deny-users", "--deny-groups"}

      # What the command line said, before the file is merged in.
      private class Flags
        property bind : String?
        property port : Int32?
        property host_key : String?
        property config_path : String?
        property? ipv6 = false
        property? check_only = false
        property? permit_root = true
        @lists = {} of String => Array(String)

        # The list the flag gave, which replaces the file's, or else the file's.
        def list(option : String, from_file : Array(String)?) : Array(String)
          @lists[option]? || from_file || [] of String
        end

        def set(option : String, value : String?) : Nil
          case option
          when "-b", "--bind"     then @bind = Args.require_value(option, value)
          when "-p", "--port"     then @port = Args.require_port(option, value)
          when "-k", "--host-key" then @host_key = Args.require_value(option, value)
          when "-c", "--config"
            raise UsageError.new("#{option} given twice") if @config_path
            @config_path = Args.require_value(option, value)
          else
            (@lists[option] ||= [] of String).concat(ArgParser.name_list(option, value))
          end
        end

        def switch(option : String) : Nil
          case option
          when "-t", "--check-config" then @check_only = true
          when "--ipv6"               then @ipv6 = true
          when "--no-root-login"      then @permit_root = false
          else
            raise UsageError.new("Unknown option: #{option}")
          end
        end
      end

      private def self.merge(flags : Flags, file : ConfigFile::Settings) : Config
        ipv6 = flags.ipv6? || file.ipv6 || false
        permit_root = flags.permit_root? && file.root_login != false
        access = AccessPolicy.new(
          flags.list("--allow-users", file.allow_users), flags.list("--allow-groups", file.allow_groups),
          flags.list("--deny-users", file.deny_users), flags.list("--deny-groups", file.deny_groups),
          permit_root)
        Config.new(bind_address(flags.bind || file.bind, ipv6), flags.port || file.port || Constants::DEFAULT_PORT,
          host_key_path: flags.host_key || file.host_key || HostKey.default_path, ipv6: ipv6, access: access)
      end

      # A comma-separated list of names. The option may be repeated, and the
      # lists add up. An empty list is a typo: it would silently allow nobody
      # (or, for a deny list, nobody).
      def self.name_list(option : String, value : String?) : Array(String)
        names = Args.require_value(option, value).split(',').map(&.strip).reject(&.empty?)
        raise UsageError.new("#{option} needs at least one name") if names.empty?
        names
      end

      private def self.bind_address(bind : String?, ipv6 : Bool) : String
        return ipv6 ? "::" : "0.0.0.0" unless bind

        # Only an IPv6 address holds a colon: not an IPv4 one, not a host name.
        if !ipv6 && bind.includes?(':')
          raise UsageError.new("#{bind} is an IPv6 address: pass --ipv6 (or set ipv6 = true in the config file) to listen on it")
        end
        bind
      end
    end
  end
end
