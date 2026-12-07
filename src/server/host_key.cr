require "age-crystal"

module AgeSh
  module Server
    # The server's long-term identity on the wire.
    #
    # The ephemeral keys exchanged during the handshake protect the session from
    # eavesdropping; this key is what lets a client tell the real server from an
    # impostor. The secret half never leaves the server, and it is stored in the
    # same AGE identity format as a user identity, so the usual tooling can read
    # it.
    module HostKey
      SECRET_KEY_PREFIX = "AGE-SECRET-KEY-"
      SECRET_KEY_HRP    = "age-secret-key-"
      SECRET_KEY_SIZE   = 32

      struct Key
        # The public half as an "age1..." string, for known_hosts and logs.
        getter public_key : String
        getter public_bytes : Bytes
        getter secret_bytes : Bytes

        def initialize(@public_key : String, @public_bytes : Bytes, @secret_bytes : Bytes)
        end
      end

      # Where the host key lives when the server is not told otherwise.
      def self.default_path : String
        File.expand_path(Constants::DEFAULT_HOST_KEY_FILE, home: true)
      end

      # Loads the host key, generating and writing one on first use. The new file
      # is created 0600 before a single byte is written into it, and an existing
      # file is tightened, so a key left readable by an older version does not
      # stay that way.
      def self.load_or_generate(path : String) : Key
        return load(path) if File.exists?(path)

        Dir.mkdir_p(File.dirname(path), mode: 0o700)
        keypair = Age.keygen
        File.open(path, "w", perm: 0o600) do |file|
          File.chmod(path, 0o600)
          file.puts(keypair.secret_key.value)
        end
        Logger.info("Generated a new host key: #{path}")
        keypair_to_key(keypair)
      end

      def self.load(path : String) : Key
        raise Error.new("host key not found: #{path}") unless File.exists?(path)
        tighten(path)
        secret = secret_key_line(path)
        begin
          hrp, secret_bytes = Age::Bech32.decode(secret)
          unless hrp == SECRET_KEY_HRP
            raise Error.new("unexpected key type #{hrp.inspect}")
          end
          unless secret_bytes.size == SECRET_KEY_SIZE
            raise Error.new("key decodes to #{secret_bytes.size} bytes, expected #{SECRET_KEY_SIZE}")
          end
          public_bytes = Age::X25519.public_from_private(secret_bytes)
          Key.new(Age::Bech32.encode("age", public_bytes), public_bytes, secret_bytes)
        rescue ex : Age::Error
          raise Error.new("invalid host key in #{path}: #{ex.message}")
        end
      end

      # An existing key left readable by other users is tightened to 0600, and
      # the server refuses to start if that fails: this key is what every client
      # pins, so a readable copy is a forgery tool, not just a tidiness issue.
      private def self.tighten(path : String) : Nil
        return if (File.info(path).permissions.value.to_i32 & 0o077) == 0
        File.chmod(path, 0o600)
      rescue ex : File::Error
        raise Error.new("host key #{path} is readable by other users and cannot be tightened: #{ex.message}")
      end

      private def self.keypair_to_key(keypair) : Key
        public_key = keypair.public_key.value
        _, public_bytes = Age::Bech32.decode(public_key)
        _, secret_bytes = Age::Bech32.decode(keypair.secret_key.value)
        Key.new(public_key, public_bytes, secret_bytes)
      end

      private def self.secret_key_line(path : String) : String
        lines = File.read_lines(path)
        line = lines.find { |candidate| candidate.strip.upcase.starts_with?(SECRET_KEY_PREFIX) }
        raise Error.new("no AGE secret key in host key file #{path}") unless line
        line.strip.upcase
      rescue ex : File::Error
        raise Error.new("cannot read host key file #{path}: #{ex.message}")
      end
    end
  end
end
