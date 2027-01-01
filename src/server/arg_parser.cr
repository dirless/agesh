module AgeSh
  module Server
    # The server command line, kept out of the entry point so its rules are
    # testable. `--version` and `--help` are the entry point's.
    module ArgParser
      # What the command line asks for: the settings to serve with, whether to
      # only check them (`-t`), and a note for each setting where a flag
      # overrode a different value from the config file, for the entry point
      # to log so the override is not silent.
      record Command, config : Config, check_only : Bool, overrides : Array(String) = [] of String

      def self.parse(args : Array(String)) : Config
        parse_command(args).config
      end

      # Flags are read first, then the config file named by `-c`, and the two
      # are merged: a flag overrides the file's value for the same setting. A
      # list flag replaces the file's list rather than adding to it, so the
      # command line says exactly who is allowed or denied; repeats of the same
      # flag still add up. `--ipv6`, `--no-root-login` and `--no-locked-logins`
      # can only turn a setting on, so a file that sets `ipv6` or denies root or
      # locked accounts cannot be undone from the command line.
      #
      # `on_override` gets each override note as soon as it is known, before
      # the merged settings are checked, so the notes are not lost when that
      # check fails.
      def self.parse_command(args : Array(String), on_override : Proc(String, Nil)? = nil) : Command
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

        path = flags.config_path
        file = path ? ConfigFile.load(path) : ConfigFile::Settings.new
        overrides = path ? overrides(flags, file, path) : [] of String
        overrides.each { |line| on_override.try(&.call(line)) }
        Command.new(merge(flags, file), flags.check_only?, overrides)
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
        property? permit_locked = true
        @lists = {} of String => Array(String)

        # The list the flag gave, or nil when the flag was not given.
        def flag_list(option : String) : Array(String)?
          @lists[option]?
        end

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
          when "--no-locked-logins"   then @permit_locked = false
          else
            raise UsageError.new("Unknown option: #{option}")
          end
        end
      end

      # One line per setting where a flag replaced a different value the file
      # set. A flag that repeats the file's value is not an override.
      private def self.overrides(flags : Flags, file : ConfigFile::Settings, path : String) : Array(String)
        override_candidates(flags, file).compact_map do |flag, key, given, from_file|
          next unless given && from_file && given != from_file
          "#{flag} overrides #{key} = #{from_file} from #{path}"
        end
      end

      # For each setting: the flag as written, the file's key, and both values
      # rendered the way the file writes them (nil where that side is unset).
      private def self.override_candidates(flags : Flags, file : ConfigFile::Settings)
        candidates = [
          {"--bind #{flags.bind}", "bind", flags.bind.try(&.inspect), file.bind.try(&.inspect)},
          {"--port #{flags.port}", "port", flags.port.try(&.to_s), file.port.try(&.to_s)},
          {"--host-key #{flags.host_key}", "host_key", flags.host_key.try(&.inspect), file.host_key.try(&.inspect)},
          {"--ipv6", "ipv6", flags.ipv6? ? "true" : nil, file.ipv6.try(&.to_s)},
          {"--no-root-login", "root_login", flags.permit_root? ? nil : "false", file.root_login.try(&.to_s)},
          {"--no-locked-logins", "locked_logins", flags.permit_locked? ? nil : "false", file.locked_logins.try(&.to_s)},
        ]
        {
          {"--allow-users", "allow_users", file.allow_users},
          {"--allow-groups", "allow_groups", file.allow_groups},
          {"--deny-users", "deny_users", file.deny_users},
          {"--deny-groups", "deny_groups", file.deny_groups},
        }.each do |option, key, from_file|
          given = flags.flag_list(option)
          candidates << {"#{option} #{given.try(&.join(','))}", key, given.try(&.inspect), from_file.try(&.inspect)}
        end
        candidates
      end

      private def self.merge(flags : Flags, file : ConfigFile::Settings) : Config
        ipv6 = flags.ipv6? || file.ipv6 || false
        permit_root = flags.permit_root? && file.root_login != false
        permit_locked = flags.permit_locked? && file.locked_logins != false
        check_shadow_support(permit_locked, !flags.permit_locked?, file)
        access = AccessPolicy.new(
          flags.list("--allow-users", file.allow_users), flags.list("--allow-groups", file.allow_groups),
          flags.list("--deny-users", file.deny_users), flags.list("--deny-groups", file.deny_groups),
          permit_root, permit_locked)
        Config.new(bind_address(flags.bind, file, ipv6), flags.port || file.port || Constants::DEFAULT_PORT,
          host_key_path: flags.host_key || file.host_key || HostKey.default_path, ipv6: ipv6, access: access,
          source_ipv6_prefix: file.source_ipv6_prefix || Config::SOURCE_IPV6_PREFIX)
      end

      # Refusing locked accounts needs shadow(5). Where there is none the option
      # is an error at startup, so it cannot silently let everyone in.
      def self.check_shadow_support(permit_locked : Bool, from_flag : Bool, file : ConfigFile::Settings,
                                    supported : Bool = AccountPolicy::SHADOW_SUPPORTED) : Nil
        return if permit_locked || supported
        message = "refusing locked accounts needs shadow(5), which this system does not have"
        raise UsageError.new("--no-locked-logins: #{message}") if from_flag
        raise ConfigError.new("#{file.locate("locked_logins")}: #{message}")
      end

      # A comma-separated list of names. The option may be repeated, and the
      # lists add up. An empty list is a typo: it would silently allow nobody
      # (or, for a deny list, nobody).
      def self.name_list(option : String, value : String?) : Array(String)
        names = Args.require_value(option, value).split(',').map(&.strip).reject(&.empty?)
        raise UsageError.new("#{option} needs at least one name") if names.empty?
        names
      end

      # A bind address that fails the rule is a command-line error when a flag
      # gave it, and a config error, naming the file and key, when the file did.
      private def self.bind_address(flag : String?, file : ConfigFile::Settings, ipv6 : Bool) : String
        bind = flag || file.bind
        return ipv6 ? "::" : "0.0.0.0" unless bind

        # Only an IPv6 address holds a colon: not an IPv4 one, not a host name.
        if !ipv6 && bind.includes?(':')
          hint = "#{bind} is an IPv6 address: pass --ipv6 (or set ipv6 = true in the config file) to listen on it"
          raise UsageError.new(hint) if flag
          raise ConfigError.new("#{file.locate("bind")}: #{hint}")
        end
        bind
      end
    end
  end
end
