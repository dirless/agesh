require "age-crystal"

module AgeSh
  module Server
    # The server's long-term identity on the wire.
    #
    # The ephemeral keys exchanged during the handshake protect the session from
    # eavesdropping; this key is what lets a client tell the real server from an
    # impostor. The secret half never leaves the server. It is a post-quantum
    # X-Wing (ML-KEM-768 + X25519) key in the `AGE-SECRET-KEY-PQ-1...` format
    # that age uses, one line with perhaps comment lines around it.
    module HostKey
      SECRET_KEY_PREFIX = Crypto::PQKey::SECRET_PREFIX
      # The prefix of a classical X25519 key, which is recognised only to refuse
      # it with a clear message.
      CLASSICAL_PREFIX = "AGE-SECRET-KEY-1"

      # A key file is one 77 character line and perhaps a comment or two.
      MAX_FILE_BYTES = 4096

      # A new key is built under a temporary name in the same directory.
      TEMP_PREFIX = ".host_key"
      FILE_MODE   = 0o600

      struct Key
        # The public half as an "age1pq1..." string, for known_hosts and logs.
        getter public_key : String
        getter public_bytes : Bytes
        # SHA256 fingerprint of the public key, for display only.
        getter fingerprint : String
        # The expanded private key, built once so a connection does not repeat
        # the ML-KEM key generation. The seed is not kept.
        getter private_key : Age::HPKE::XWingSuite::PrivateKey

        def initialize(@public_key : String, @public_bytes : Bytes, @private_key : Age::HPKE::XWingSuite::PrivateKey)
          @fingerprint = Crypto::PQKey.fingerprint(@public_bytes)
        end

        # Expands a 32-byte seed. The caller still owns (and should zeroize) it.
        def self.from_seed(seed : Bytes) : Key
          private_key = Crypto::PQKey.expand(seed)
          public_bytes = private_key.public_key
          new(Crypto::PQKey.public_key_string(public_bytes), public_bytes, private_key)
        end
      end

      # Where the host key lives when the server is not told otherwise.
      def self.default_path : String
        File.expand_path(Constants::DEFAULT_HOST_KEY_FILE, home: true)
      end

      # Loads the host key, generating and writing one on first use.
      def self.load_or_generate(path : String) : Key
        # A link, even a dangling one, counts as present: `load` refuses it.
        return load(path) if File.info?(path, follow_symlinks: false)
        generate(path)
      rescue ex : File::Error
        raise Error.new("cannot access host key #{path}: #{ex.message}")
      end

      # Writes a new key unless something is already at `path`, then loads what
      # is there. The key is completed under a temporary name (created O_EXCL,
      # 0600) and then linked into place, which fails rather than replace or
      # follow anything. So a server starting at the same time sees a whole key
      # or none, and all of them end up with the same one.
      def self.generate(path : String) : Key
        dir = File.dirname(path)
        Dir.mkdir_p(dir, mode: 0o700)
        check_directory(dir, LibC.geteuid.to_i32)

        temp = File.tempfile(TEMP_PREFIX, ".tmp", dir: dir)
        begin
          temp.chmod(FILE_MODE)
          temp.puts(Crypto::PQKey.generate[0])
          temp.flush
          temp.fsync
          publish(temp.path, path)
        ensure
          temp.close
          temp.delete
        end
        load(path)
      rescue ex : File::Error | IO::Error
        raise Error.new("cannot create host key #{path}: #{ex.message}")
      end

      private def self.publish(temp_path : String, path : String) : Nil
        File.link(temp_path, path)
        Logger.info("Generated a new host key: #{path}")
      rescue File::AlreadyExistsError
        # Another server got there first; its key is the one to use.
      end

      # The key must be a regular file, not a link, owned by `uid`, in a
      # directory only `uid` or root can change. A root-owned key is refused
      # unless the server is root: another account could only read it through
      # group or ACL access, which means the secret is not the server's alone.
      def self.load(path : String, uid : Int32 = LibC.geteuid.to_i32) : Key
        secret = secret_key_line(read_verified(path, uid), path)
        seed = begin
          Crypto::PQKey.parse_secret(secret)
        rescue ex : Error
          raise Error.new("invalid host key in #{path}: #{ex.message}")
        end
        begin
          Key.from_seed(seed)
        rescue ex : Error
          raise Error.new("invalid host key in #{path}: #{ex.message}")
        ensure
          Age::Secure.zeroize(seed)
        end
      end

      # The file is opened once, and the checks, the chmod and the read all use
      # that descriptor, so it cannot be swapped between them.
      private def self.read_verified(path : String, uid : Int32) : String
        io = SafeOpen.read_only(path)
        if io.is_a?(Errno)
          raise Error.new("host key not found: #{path}") if io == Errno::ENOENT
          reason = io == Errno::ELOOP ? "it is a symbolic link" : io.message
          raise Error.new("cannot open host key #{path}: #{reason}")
        end

        begin
          info = io.info
          check_file(info, path, uid)
          check_directory(File.dirname(path), uid)
          tighten(io, info, path)
          read_capped(io, path)
        ensure
          io.close
        end
      rescue ex : File::Error | IO::Error
        raise Error.new("cannot read host key file #{path}: #{ex.message}")
      end

      private def self.check_file(info : File::Info, path : String, uid : Int32) : Nil
        Client::SafePath.check_file(info, path, "host key", uid)
        return if info.owner_id.to_i32 == uid
        raise Error.new("host key #{path} is owned by uid #{info.owner_id}, not the server's uid #{uid}")
      end

      private def self.check_directory(dir : String, uid : Int32) : Nil
        Client::SafePath.check_directory(dir, "host key directory", uid)
      end

      # An existing key left readable by other users is tightened to 0600, and
      # the server refuses to start if that fails: this key is what every client
      # pins, so a readable copy is a forgery tool, not just a tidiness issue.
      private def self.tighten(io : IO::FileDescriptor, info : File::Info, path : String) : Nil
        return if (info.permissions.value.to_i32 & 0o077) == 0
        return if LibC.fchmod(io.fd, FILE_MODE) == 0
        raise Error.new("host key #{path} is readable by other users and cannot be tightened: #{Errno.value.message}")
      end

      # Bounded by the bytes read, so a file growing under us is refused too.
      private def self.read_capped(io : IO, path : String) : String
        buffer = IO::Memory.new
        if IO.copy(io, buffer, MAX_FILE_BYTES + 1) > MAX_FILE_BYTES
          raise Error.new("host key file #{path} is larger than #{MAX_FILE_BYTES} bytes")
        end
        buffer.to_s
      end

      # The first post-quantum key line. Comment lines (as `age-keygen` writes
      # them) are ignored, and a classical line does not hide a later
      # post-quantum one; a file with only classical keys is refused by name.
      private def self.secret_key_line(contents : String, path : String) : String
        candidates = contents.lines.map(&.strip).reject { |line| line.empty? || line.starts_with?('#') }
        if line = candidates.find(&.upcase.starts_with?(SECRET_KEY_PREFIX))
          return line
        end
        if candidates.any?(&.upcase.starts_with?(CLASSICAL_PREFIX))
          raise Error.new(
            "host key #{path} is a classical X25519 key; classical host keys are no longer supported. " \
            "Remove the file so that a post-quantum host key is generated, then pin the new key on the clients")
        end
        raise Error.new("no AGE post-quantum secret key in host key file #{path}")
      end
    end
  end
end
