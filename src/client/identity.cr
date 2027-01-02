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

      # The directory a file lives in is only as safe as the path to it: whoever
      # owns a directory above it, or can write to it, can swap that directory —
      # and everything under it — behind the checks on the directory itself. So
      # the whole chain up to the root is checked. A sticky directory on the way
      # up (like /tmp) is the exception, as in `AuthorizedKeys`: sticky means
      # another user cannot rename or replace an entry they do not own. The
      # directory holding the file itself gets no such exemption.
      def self.check_directory_tree(path : String, what : String, uid : Int32 = LibC.getuid.to_i32) : Nil
        check_directory(path, what, uid)
        current = File.dirname(path)
        loop do
          check_ancestor(current, what, uid)
          parent = File.dirname(current)
          break if parent == current
          current = parent
        end
      end

      # As `check_directory`, but a sticky directory on the way up may be group
      # or world writable: there another user can only add entries of their own,
      # not replace ones they do not own. Ownership has no such exemption: the
      # owner of a directory can swap the directory itself, sticky or not.
      private def self.check_ancestor(path : String, what : String, uid : Int32) : Nil
        info = File.info(path, follow_symlinks: false)
        raise Error.new("#{what} #{path} is a symbolic link") if info.symlink?
        raise Error.new("#{what} #{path} is not a directory") unless info.directory?
        unless trusted_owner?(info, uid)
          raise Error.new("#{what} #{path} is owned by uid #{info.owner_id}, not this user or root")
        end
        mode = info.permissions.value.to_i32
        if (mode & UNSAFE_BITS) != 0 && !info.flags.sticky?
          raise Error.new("#{what} #{path} is group or world writable (mode 0#{mode.to_s(8)}); chmod 700 it before use")
        end
      end
    end

    # A decoded post-quantum AGE identity file: the public key and the expanded
    # X-Wing private key the protocol needs. Both binaries load identities
    # through `load`, so the file format is parsed in one place and every
    # failure is an `Error` a CLI can print, not a bare exception with a
    # backtrace.
    struct Identity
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

      # An identity file is one 77 character key line and a few comment lines.
      MAX_FILE_BYTES = 4096

      # The public key as an "age1pq1..." string, ready for the wire.
      getter public_key : String
      # The 1216 raw X-Wing public key bytes.
      getter public_bytes : Bytes
      # SHA256 fingerprint of the public key, for display only.
      getter fingerprint : String
      # The expanded private key, built once at load. The seed is not kept.
      getter private_key : Age::HPKE::XWingSuite::PrivateKey

      def initialize(@public_key : String, @public_bytes : Bytes, @private_key : Age::HPKE::XWingSuite::PrivateKey)
        @fingerprint = Crypto::PQKey.fingerprint(@public_bytes)
      end

      # Overwrites the expanded private key. Call this once authentication has
      # been proven: the expanded key is kept for the session's lifetime
      # otherwise, and it is the long-term secret an attacker with a core dump
      # would want. Idempotent; a wiped key raises on decapsulation instead of
      # deriving from zeroed material.
      def wipe : Nil
        @private_key.wipe
      end

      # The text of an identity file, in `age-keygen`'s layout: a creation time
      # and the public key as comments, then the secret key line.
      def self.file_contents(secret : String, public_key : String, created : Time = Time.utc) : String
        "# created: #{created.to_utc.to_rfc3339}\n# public key: #{public_key}\n#{secret}\n"
      end

      # Reads the identity file at `path` and decodes its secret key.
      #
      # The file is opened no-follow and checked on the open descriptor, like
      # every other secret or pin file: a symbolic link, FIFO or device, or one
      # owned by another local user, is refused without blocking, and the
      # directory must be one no other local user can write to. A file
      # readable by other users is tightened to 0600 after a warning rather
      # than refused, so a loose mode never locks the user out of their own key.
      #
      # AGE keys are bech32, whose canonical form is upper case but which is
      # valid in either case; the line may also be indented or carry trailing
      # whitespace, and comment and blank lines are skipped. Anything else
      # about the file is an error: a missing file, a file with no post-quantum
      # secret key line (a classical key gets a message of its own), or a key
      # that does not decode.
      def self.load(path : String) : Identity
        line = Crypto::PQKey.secret_key_line(
          read_verified(path), "identity", path,
          "Classical identities are no longer supported: run `agesh keygen -f` to create a post-quantum identity, then register the new public key in the server's ~/.age/authorized_keys")
        seed = begin
          Crypto::PQKey.parse_secret(line)
        rescue ex : Error
          raise Error.new("invalid secret key in #{path}: #{ex.message}")
        end
        begin
          private_key = Crypto::PQKey.expand(seed)
          public_bytes = private_key.public_key
          Identity.new(Crypto::PQKey.public_key_string(public_bytes), public_bytes, private_key)
        rescue ex : Error
          raise Error.new("invalid secret key in #{path}: #{ex.message}")
        ensure
          Age::Secure.zeroize(seed)
        end
      end

      # One line of advice about the identity file and its directory, or nil
      # when both are private. `load` refuses an exposed directory outright and
      # warns about an exposed file itself; this composes both warnings for a
      # caller that only wants to advise, testably and without printing.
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

      # The file is opened once, and the checks, the warning, the chmod and
      # the read all use that descriptor, so nothing planted at the path
      # afterwards — a link, a FIFO, another user's file — can be read through
      # or written to. See `SafeOpen` for what the open itself refuses.
      private def self.read_verified(path : String) : String
        io = SafeOpen.read_only(path)
        if io.is_a?(Errno)
          raise Error.new("identity file not found: #{path}") if io == Errno::ENOENT
          reason = io == Errno::ELOOP ? "is a symbolic link" : io.message
          raise Error.new("cannot read identity file #{path}: #{reason}")
        end

        begin
          info = io.info
          SafePath.check_file(info, path, "identity file")
          SafePath.check_directory_tree(File.dirname(path), "identity directory")
          warn_and_tighten(io, info, path)
          read_capped(io, path)
        ensure
          io.close
        end
      rescue ex : File::Error | IO::Error
        raise Error.new("cannot read identity file #{path}: #{ex.message}")
      end

      # Warn and tighten rather than refuse: locking a user out of their own
      # key is worse than a readable one, but a warning alone leaves the secret
      # readable by every local user for the life of the session. The chmod
      # goes through the checked descriptor, so it can only touch the file that
      # was verified; a failure is an error because continuing would load a key
      # every local user can read.
      private def self.warn_and_tighten(io : IO::FileDescriptor, info : File::Info, path : String) : Nil
        mode = info.permissions.value.to_i32
        return if (mode & EXPOSED_FILE_BITS) == 0

        STDERR.puts "Warning: identity file #{path} is readable by other users (mode #{mode.to_s(8)}); fix with: chmod 600 #{path}"
        if LibC.fchmod(io.fd, PRIVATE_MODE) != 0
          raise Error.new("cannot tighten permissions on #{path}: #{Errno.value.message}")
        end
      end

      # Bounded by the bytes read, so a file growing under us is refused too.
      # The buffer holds the raw secret key line, so it is zeroized before it
      # is returned, not left for the garbage collector to move around.
      private def self.read_capped(io : IO, path : String) : String
        buffer = IO::Memory.new
        if IO.copy(io, buffer, MAX_FILE_BYTES + 1) > MAX_FILE_BYTES
          raise Error.new("identity file #{path} is larger than #{MAX_FILE_BYTES} bytes")
        end
        contents = buffer.to_s
        Age::Secure.zeroize(buffer.to_slice)
        contents
      end

      # Creates a key directory 0700 when it is missing, and refuses one another
      # local user could rewrite: a writable ~/.age lets them plant a symlink or
      # swap a key file between the check and the write.
      def self.prepare_directory(dir : String) : Nil
        Dir.mkdir_p(dir, mode: 0o700) unless Dir.exists?(dir)
        SafePath.check_directory_tree(dir, "identity directory")
      rescue ex : File::Error
        raise Error.new("cannot prepare identity directory #{dir}: #{ex.message}")
      end

      # Writes the secret half 0600. An existing regular file is replaced
      # atomically, but a link or another kind of file is refused outright, so
      # anything planted at the path cannot redirect the write.
      def self.write_secret(path : String, contents : String) : Nil
        contents += "\n" unless contents.ends_with?('\n')
        write_file(path, contents, PRIVATE_MODE, "identity file", force: true)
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
        AtomicWrite.write(path, content, mode, TEMP_PREFIX)
      rescue ex : File::Error
        raise Error.new("cannot write #{what} #{path}: #{ex.message}")
      end
    end
  end
end
