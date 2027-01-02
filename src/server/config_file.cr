require "toml"

module AgeSh
  module Server
    # The config file is unusable: it is unsafe to read, is not valid TOML, or
    # holds a key or value the server does not accept. The message names the
    # file and, where it can, the key and the line.
    # When the file has several bad keys, `errors` holds one message for each
    # and the message is those joined by newlines.
    class ConfigError < Error
      getter errors : Array(String)

      def initialize(message : String? = nil)
        @errors = [message.to_s]
        super(message)
      end

      def initialize(@errors : Array(String))
        super(@errors.join('\n'))
      end
    end

    # The settings of `agesh-server -c FILE`. The file decides who may log in,
    # so it is read the way the host key is: one descriptor, a regular file
    # that is not a link, owned by root or the server's user, not writable by
    # group or others, in a directory that is not either, with a size cap. It
    # is then parsed strictly: an unknown key (a typo such as `deny_user` would
    # otherwise allow a login), a value of the wrong type or an invalid value
    # is an error and the server does not start.
    module ConfigFile
      # A config file is a few dozen lines.
      MAX_FILE_BYTES = 64 * 1024

      # TOML nests arrays and inline tables without limit, and the parser
      # recurses for each level. No setting needs one, so a file nested deeper
      # than this is refused before the parser sees it.
      MAX_NESTING = 16

      KEYS = %w[bind ipv6 port host_key allow_users allow_groups deny_users deny_groups root_login locked_logins source_ipv6_prefix]

      # What the file sets; nil is a key the file leaves out.
      struct Settings
        getter bind : String?
        getter ipv6 : Bool?
        getter port : Int32?
        getter host_key : String?
        getter allow_users : Array(String)?
        getter allow_groups : Array(String)?
        getter deny_users : Array(String)?
        getter deny_groups : Array(String)?
        getter root_login : Bool?
        getter locked_logins : Bool?
        getter source_ipv6_prefix : Int32?
        # The file these came from and the line of each key in it, so a rule
        # that fails on the merged settings can still name its source.
        getter path : String?
        getter lines : Hash(String, Int32)

        # The start of a message about `key` as the file wrote it, such as
        # `/etc/agesh/agesh-server.toml:3: key "bind"`.
        def locate(key : String) : String
          line = lines[key]?
          "#{path}#{line ? ":#{line}" : ""}: key #{key.inspect}"
        end

        def initialize(
          @bind : String? = nil,
          @ipv6 : Bool? = nil,
          @port : Int32? = nil,
          @host_key : String? = nil,
          @allow_users : Array(String)? = nil,
          @allow_groups : Array(String)? = nil,
          @deny_users : Array(String)? = nil,
          @deny_groups : Array(String)? = nil,
          @root_login : Bool? = nil,
          @locked_logins : Bool? = nil,
          @source_ipv6_prefix : Int32? = nil,
          @path : String? = nil,
          @lines = {} of String => Int32,
        )
        end
      end

      # Reads, checks and parses the file at `path`. `uid` is the user the
      # server runs as.
      def self.load(path : String, uid : Int32 = LibC.geteuid.to_i32) : Settings
        parse(read_verified(path, uid), path)
      end

      # Parses the contents of the file named `path`; `path` is only for the
      # messages. Raises `ConfigError` and nothing else.
      def self.parse(contents : String, path : String) : Settings
        raise ConfigError.new("#{path}: is larger than #{MAX_FILE_BYTES} bytes") if contents.bytesize > MAX_FILE_BYTES
        raise ConfigError.new("#{path}: is not valid UTF-8") unless contents.valid_encoding?
        raise ConfigError.new("#{path}: nested more than #{MAX_NESTING} levels deep") if too_deep?(contents)

        table = begin
          TOML.parse(contents)
        rescue ex : TOML::ParseException
          raise ConfigError.new("#{path}:#{ex.line_number}: #{ex.message}")
        rescue ex
          # The parser can also fail on a number it cannot hold.
          raise ConfigError.new("#{path}: invalid TOML: #{ex.message}")
        end
        build(table, contents, path)
      end

      # Every bad key is collected, so one run reports them all, in the order
      # of the file.
      private def self.build(table : TOML::Table, contents : String, path : String) : Settings
        errors = [] of {Int32, String}
        table.each_key do |key|
          next if KEYS.includes?(key)
          fail = error(path, contents, key, "unknown key (expected one of #{KEYS.join(", ")})")
          errors << {line_of(contents, key) || 0, fail.message.to_s}
        end

        lines = {} of String => Int32
        KEYS.each { |key| line_of(contents, key).try { |line| lines[key] = line } if table.has_key?(key) }

        settings = Settings.new(
          bind: attempt(errors, lines, "bind") { string(table, "bind", contents, path) },
          ipv6: attempt(errors, lines, "ipv6") { bool(table, "ipv6", contents, path) },
          port: attempt(errors, lines, "port") { port(table, contents, path) },
          host_key: attempt(errors, lines, "host_key") { host_key(table, contents, path) },
          allow_users: attempt(errors, lines, "allow_users") { names(table, "allow_users", contents, path) },
          allow_groups: attempt(errors, lines, "allow_groups") { names(table, "allow_groups", contents, path) },
          deny_users: attempt(errors, lines, "deny_users") { names(table, "deny_users", contents, path) },
          deny_groups: attempt(errors, lines, "deny_groups") { names(table, "deny_groups", contents, path) },
          root_login: attempt(errors, lines, "root_login") { bool(table, "root_login", contents, path) },
          locked_logins: attempt(errors, lines, "locked_logins") { bool(table, "locked_logins", contents, path) },
          source_ipv6_prefix: attempt(errors, lines, "source_ipv6_prefix") { source_prefix(table, contents, path) },
          path: path, lines: lines,
        )
        raise ConfigError.new(errors.sort_by(&.[0]).map(&.[1])) unless errors.empty?
        settings
      end

      # The block's value, or nil with its error added to `errors`.
      private def self.attempt(errors : Array({Int32, String}), lines : Hash(String, Int32), key : String, &)
        yield
      rescue ex : ConfigError
        errors << {lines[key]? || 0, ex.message.to_s}
        nil
      end

      private def self.string(table : TOML::Table, key : String, contents : String, path : String) : String?
        return unless value = table[key]?
        text = value.as_s? || raise error(path, contents, key, "must be a string")
        raise error(path, contents, key, "must not be empty") if text.empty?
        raise error(path, contents, key, "must not contain a control character") if text.each_char.any?(&.control?)
        text
      end

      private def self.host_key(table : TOML::Table, contents : String, path : String) : String?
        return unless text = string(table, "host_key", contents, path)
        # The shell expands a `~` for the flag; nothing does for the file.
        text.starts_with?("~/") ? File.expand_path(text, home: true) : text
      end

      private def self.bool(table : TOML::Table, key : String, contents : String, path : String) : Bool?
        return unless value = table[key]?
        raw = value.raw
        raw.is_a?(Bool) ? raw : raise error(path, contents, key, "must be true or false")
      end

      private def self.port(table : TOML::Table, contents : String, path : String) : Int32?
        return unless value = table["port"]?
        number = value.as_i64? || raise error(path, contents, "port", "must be an integer")
        unless Args::MIN_PORT <= number <= Args::MAX_PORT
          raise error(path, contents, "port", "#{number} is outside #{Args::MIN_PORT}..#{Args::MAX_PORT}")
        end
        number.to_i32
      end

      # The IPv6 source prefix, 32 to 127 bits (see SourceKey).
      private def self.source_prefix(table : TOML::Table, contents : String, path : String) : Int32?
        return unless value = table["source_ipv6_prefix"]?
        number = value.as_i64? || raise error(path, contents, "source_ipv6_prefix", "must be an integer")
        unless SourceKey::MIN_PREFIX <= number <= SourceKey::MAX_PREFIX
          raise error(path, contents, "source_ipv6_prefix", "#{number} is outside #{SourceKey::MIN_PREFIX}..#{SourceKey::MAX_PREFIX}")
        end
        number.to_i32
      end

      # A list of exact user or group names. A name that is empty or holds a
      # comma or white space cannot match an account, and in an allow list that
      # would lock everyone out, so it is an error rather than a name. The
      # list itself must not be empty either: an empty allow list would
      # silently allow everyone, as ArgParser.name_list refuses on the command
      # line.
      private def self.names(table : TOML::Table, key : String, contents : String, path : String) : Array(String)?
        return unless value = table[key]?
        items = value.as_a? || raise error(path, contents, key, "must be a list of strings")
        raise error(path, contents, key, "must not be empty") if items.empty?
        items.map do |item|
          name = item.as_s? || raise error(path, contents, key, "must be a list of strings")
          if name.empty? || name.each_char.any? { |char| char == ',' || char.whitespace? || char.control? }
            raise error(path, contents, key, "#{name.inspect} is not a valid name")
          end
          name
        end
      end

      private def self.error(path : String, contents : String, key : String, problem : String) : ConfigError
        if line = line_of(contents, key)
          ConfigError.new("#{path}:#{line}: key #{key.inspect}: #{problem}")
        else
          ConfigError.new("#{path}: key #{key.inspect}: #{problem}")
        end
      end

      # The first line that starts like an assignment to `key`, for a message;
      # the parser reports a line only for a syntax error.
      private def self.line_of(contents : String, key : String) : Int32?
        pattern = /^\s*["']?#{Regex.escape(key)}["']?\s*[=.]/
        contents.each_line.with_index(1) do |line, number|
          return number if pattern.matches?(line)
        end
      end

      # The deepest run of open brackets and braces, counted without regard to
      # strings and comments: a file that nests this deep is not a config file.
      private def self.too_deep?(contents : String) : Bool
        depth = 0
        contents.each_byte do |byte|
          case byte
          when '['.ord, '{'.ord
            depth += 1
            return true if depth > MAX_NESTING
          when ']'.ord, '}'.ord
            depth -= 1 if depth > 0
          end
        end
        false
      end

      private def self.read_verified(path : String, uid : Int32) : String
        io = SafeOpen.read_only(path)
        if io.is_a?(Errno)
          raise ConfigError.new("config file not found: #{path}") if io == Errno::ENOENT
          reason = io == Errno::ELOOP ? "it is a symbolic link" : io.message
          raise ConfigError.new("cannot open config file #{path}: #{reason}")
        end

        begin
          info = io.info
          check_file(info, path, uid)
          Client::SafePath.check_directory_tree(File.dirname(path), "config file directory", uid)
          read_capped(io, path)
        ensure
          io.close
        end
      rescue ex : ConfigError
        raise ex
      rescue ex : Error
        # A refusal from SafePath, which names the path itself.
        raise ConfigError.new(ex.message)
      rescue ex : File::Error | IO::Error
        raise ConfigError.new("cannot read config file #{path}: #{ex.message}")
      end

      private def self.check_file(info : File::Info, path : String, uid : Int32) : Nil
        Client::SafePath.check_file(info, path, "config file", uid)
        if (info.permissions.value.to_i32 & Client::SafePath::UNSAFE_BITS) != 0
          raise ConfigError.new("config file #{path} is group or world writable (mode 0#{info.permissions.value.to_s(8)}); chmod 644 it")
        end
      end

      # Bounded by the bytes read, so a file growing under us is refused too.
      private def self.read_capped(io : IO, path : String) : String
        buffer = IO::Memory.new
        if IO.copy(io, buffer, MAX_FILE_BYTES + 1) > MAX_FILE_BYTES
          raise ConfigError.new("config file #{path} is larger than #{MAX_FILE_BYTES} bytes")
        end
        buffer.to_s
      end
    end
  end
end
