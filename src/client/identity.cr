module AgeSh
  module Client
    # A decoded AGE identity file: the public key string and the raw X25519
    # halves the protocol needs. Both binaries load identities through `load`,
    # so the file format is parsed in one place and every failure is an `Error`
    # a CLI can print, not a bare exception with a backtrace.
    struct Identity
      # An identity line carries the secret key alone: the public key is derived.
      SECRET_KEY_PREFIX = "AGE-SECRET-KEY-"
      # The bech32 human-readable part of a secret key (separator removed).
      SECRET_KEY_HRP  = "age-secret-key-"
      SECRET_KEY_SIZE = 32

      # Mode bits that hand the secret to another user: any group or world bit.
      EXPOSED_FILE_BITS = 0o077

      # Mode bits that let another user replace or rename the identity file.
      EXPOSED_DIR_BITS = 0o022

      # The public key as an "age1..." string, ready for the wire.
      getter public_key : String
      # The 32 raw X25519 secret bytes.
      getter secret_bytes : Bytes
      # The 32 raw X25519 public bytes.
      getter public_bytes : Bytes

      def initialize(@public_key : String, @secret_bytes : Bytes, @public_bytes : Bytes)
      end

      # Reads the identity file at `path` and decodes its secret key.
      #
      # AGE keys are bech32, whose canonical form is upper case but which is
      # valid in either case; the line may also be indented or carry trailing
      # whitespace. Anything else about the file is an error: a missing file, a
      # file with no secret key line, a key that is not valid bech32 under the
      # age-secret-key- HRP, or one that does not decode to 32 bytes.
      def self.load(path : String) : Identity
        raise Error.new("identity file not found: #{path}") unless File.exists?(path)

        # Warn, never refuse: ssh and age do the same, because locking a user
        # out of their own key is worse than a readable one.
        if warning = permissions_warning(path)
          STDERR.puts "Warning: #{warning}"
        end

        secret = secret_key_line(path)
        begin
          Age::SecretKey.new(secret)
          hrp, secret_bytes = Age::Bech32.decode(secret)
          unless hrp == SECRET_KEY_HRP
            raise Error.new("unexpected key type #{hrp.inspect}")
          end
          unless secret_bytes.size == SECRET_KEY_SIZE
            raise Error.new("key decodes to #{secret_bytes.size} bytes, expected #{SECRET_KEY_SIZE}")
          end
          public_bytes = Age::X25519.public_from_private(secret_bytes)
          Identity.new(Age::Bech32.encode("age", public_bytes), secret_bytes, public_bytes)
        rescue ex : Age::Error
          raise Error.new("invalid secret key in #{path}: #{ex.message}")
        end
      end

      # One line of advice about the identity file and its directory, or nil
      # when both are private. Split out from `load` so the check is testable
      # without capturing stderr and so a caller can print it its own way.
      #
      # The file itself only has to be unreadable by other users (0600). The
      # directory matters as well, because a group or world writable one lets
      # someone else swap the file for their own key, so it is named too.
      def self.permissions_warning(path : String) : String?
        warnings = [] of String

        if mode = mode_of(path)
          if (mode & EXPOSED_FILE_BITS) != 0
            warnings << "identity file #{path} is readable by other users (mode #{mode.to_s(8)}); fix with: chmod 600 #{path}"
          end
        end

        dir = File.dirname(path)
        if dir_mode = mode_of(dir)
          if (dir_mode & EXPOSED_DIR_BITS) != 0
            warnings << "identity directory #{dir} is writable by other users (mode #{dir_mode.to_s(8)}); fix with: chmod 700 #{dir}"
          end
        end

        warnings.empty? ? nil : warnings.join("; ")
      end

      # Permission bits of `path`, or nil when it cannot be stat'ed (a path a
      # caller already accepted must not turn into a second error here).
      private def self.mode_of(path : String) : Int32?
        # File::Permissions#value is a narrowed mode_t; widen it to compare
        # against the octal constants without a cast at every use.
        File.info(path).permissions.value.to_i32
      rescue File::Error
        nil
      end

      # Loads an identity for a command line. A bad file is one line on stderr
      # and exit 1, which is what a user with a stale `-i` path needs to see.
      def self.load_or_exit(path : String) : Identity
        load(path)
      rescue ex : Error
        STDERR.puts "Error: #{ex.message}"
        LibC.exit(1)
      end

      # The file's secret key line, normalised to upper case so a key a user
      # typed in lower case still loads.
      private def self.secret_key_line(path : String) : String
        lines = read_lines(path)
        line = lines.find { |candidate| candidate.strip.upcase.starts_with?(SECRET_KEY_PREFIX) }
        raise Error.new("no AGE secret key in #{path}") unless line
        line.strip.upcase
      end

      private def self.read_lines(path : String) : Array(String)
        File.read_lines(path)
      rescue ex : File::Error
        raise Error.new("cannot read identity file #{path}: #{ex.message}")
      end
    end
  end
end
