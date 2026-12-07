module AgeSh
  module Client
    # Checks shared by the files that hold a secret or a trust pin: each must be
    # owned by this user (or root) and live in a directory no other local user
    # can write to, or that user can replace it behind the owner's back.
    module SafePath
      # Group and world write bits: either lets another user rewrite or rename
      # the entry.
      UNSAFE_BITS = 0o022

      # Anything a local attacker can write is a way to point a read or a write
      # somewhere the user did not ask for, so only this uid and root are
      # trusted as owners.
      def self.trusted_owner?(info : File::Info, uid : Int32 = LibC.getuid.to_i32) : Bool
        owner = info.owner_id.to_i32
        owner == uid || owner == 0
      end

      # A link, socket or device is refused: only a plain file is ever read or
      # written through.
      def self.check_file(info : File::Info, path : String, what : String, uid : Int32 = LibC.getuid.to_i32) : Nil
        raise Error.new("#{what} #{path} is a symbolic link") if info.symlink?
        raise Error.new("#{what} #{path} is not a regular file") unless info.file?
        unless trusted_owner?(info, uid)
          raise Error.new("#{what} #{path} is owned by uid #{info.owner_id}, not this user or root")
        end
      end

      # A directory a group or another user can write to lets them replace every
      # file inside it, so it is refused rather than trusted.
      def self.check_directory(path : String, what : String, uid : Int32 = LibC.getuid.to_i32) : Nil
        info = File.info(path, follow_symlinks: false)
        raise Error.new("#{what} #{path} is a symbolic link") if info.symlink?
        raise Error.new("#{what} #{path} is not a directory") unless info.directory?
        unless trusted_owner?(info, uid)
          raise Error.new("#{what} #{path} is owned by uid #{info.owner_id}, not this user or root")
        end
        mode = info.permissions.value.to_i32
        if (mode & UNSAFE_BITS) != 0
          raise Error.new("#{what} #{path} is group or world writable (mode 0#{mode.to_s(8)}); chmod 700 it before use")
        end
      end
    end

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

      # A new key file is built under a temporary name in the same directory and
      # renamed over the target, so no reader ever sees a half-written file.
      TEMP_PREFIX = ".agesh-key-"

      # The secret must not be readable by anyone else from the moment it exists;
      # the public half is left readable so it is easy to copy elsewhere.
      PRIVATE_MODE = 0o600
      PUBLIC_MODE  = 0o644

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

        # Warn and tighten rather than refuse: locking a user out of their own
        # key is worse than a readable one, but a warning alone leaves the
        # secret readable by every local user for the life of the session.
        if warning = permissions_warning(path)
          STDERR.puts "Warning: #{warning}"
          tighten(path)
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

      # Creates a key directory 0700 when it is missing, and refuses one another
      # local user could rewrite: a writable ~/.age lets them plant a symlink or
      # swap a key file between the check and the write.
      def self.prepare_directory(dir : String) : Nil
        Dir.mkdir_p(dir, mode: 0o700) unless Dir.exists?(dir)
        SafePath.check_directory(dir, "identity directory")
      rescue ex : File::Error
        raise Error.new("cannot prepare identity directory #{dir}: #{ex.message}")
      end

      # Writes the secret half 0600. An existing regular file is replaced
      # atomically, but a link or another kind of file is refused outright, so
      # anything planted at the path cannot redirect the write.
      def self.write_secret(path : String, secret : String) : Nil
        write_file(path, "#{secret}\n", PRIVATE_MODE, "identity file", force: true)
      end

      # Writes the public half. It is not secret, so an existing regular file is
      # replaced when the user asked for it with -f; a link or another kind of
      # file is refused either way.
      def self.write_public(path : String, public_key : String, force : Bool) : Nil
        write_file(path, "#{public_key}\n", PUBLIC_MODE, "public key file", force: force)
      end

      private def self.write_file(path : String, content : String, mode : Int32, what : String, force : Bool) : Nil
        prepare_directory(File.dirname(path))
        if info = File.info?(path, follow_symlinks: false)
          SafePath.check_file(info, path, what)
          raise Error.new("#{what} #{path} already exists; use -f to overwrite") unless force
        end
        write_atomically(path, content, mode)
      rescue ex : File::Error
        raise Error.new("cannot write #{what} #{path}: #{ex.message}")
      end

      # The temp file sits in the target's directory so the rename is atomic,
      # and O_EXCL creation means a link planted at the temp name cannot be
      # written through either.
      private def self.write_atomically(path : String, content : String, mode : Int32) : Nil
        temp = File.tempfile(TEMP_PREFIX, ".tmp", dir: File.dirname(path))
        temp_path = temp.path
        raise Error.new("cannot create a temporary file next to #{path}") unless temp_path
        begin
          temp.print(content)
          temp.flush
          temp.fsync
          temp.chmod(mode)
          temp.close
          File.rename(temp_path, path)
        ensure
          File.delete(temp_path) if File.exists?(temp_path)
        end
      end

      # The warning is advice; this makes it true. A failure is an error because
      # continuing would load a key every local user can read.
      private def self.tighten(path : String) : Nil
        return unless (File.info(path).permissions.value.to_i32 & EXPOSED_FILE_BITS) != 0
        File.chmod(path, PRIVATE_MODE)
      rescue ex : File::Error
        raise Error.new("cannot tighten permissions on #{path}: #{ex.message}")
      end
    end
  end
end
