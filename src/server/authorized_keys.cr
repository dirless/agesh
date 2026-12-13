require "age-crystal"

module AgeSh
  # Check ~/.age/authorized_keys: one age1pq1... public key per line.
  # Comments (#), blank lines, and inline comments (# after key) are supported.
  module AuthorizedKeys
    # Mode bits that let somebody other than the owner write.
    GROUP_OR_WORLD_WRITE = 0o022

    # The server reads this user-controlled file before the peer has proved
    # anything, so both sizes are bounded and a file over either authorizes
    # nobody. An age1pq key is up to 1959 characters, so 4 KiB a line leaves
    # room for one with a long comment, and 256 KiB holds about 130 keys.
    MAX_FILE_BYTES = 256 * 1024
    MAX_LINE_BYTES = 4096

    # A peer with a throwaway key can make the server open and refuse a path as
    # often as it likes, so each path's refusal is logged once a minute.
    REFUSAL_LOG = Server::LogThrottle.new(60.seconds)

    # Whether `pubkey_str` is authorized by the file at `path` for the account
    # whose uid is `target_uid`, which is the account the session would run as.
    # A missing or unreadable file authorizes nobody, and neither does one that
    # is refused: see `insecure_path_reason`.
    #
    # Every line's key is validated as an age1pq public key before it is
    # compared, so a classical, malformed or mistyped line never matches. A
    # valid line matches when it spells the key exactly (the fast path, and
    # what the client sends) or when it decodes to the same public-key bytes:
    # age keys are bech32, which is case-insensitive, so the same key may be
    # written in either case.
    def self.authorized?(path : String, pubkey_str : String, target_uid : LibC::UidT) : Bool
      contents, reason = read_trusted(path, target_uid)
      if reason && (message = REFUSAL_LOG.line(path, "Refusing #{path}: #{reason}"))
        Logger.error(message)
      end
      return false unless contents

      expected = decode_public_key(pubkey_str)
      return false unless expected

      contents.each_line do |line|
        key = key_on(line)
        next unless key

        listed = decode_public_key(key)
        next unless listed

        return true if key == pubkey_str
        return true if Age::ConstantTime.eq(listed, expected)
      end
      false
    end

    # Why the file at `path` is refused: it is a link or not a regular file, it
    # is over a size cap, or it fails the sshd StrictModes check, under which the
    # key file and the .age directory holding it must not be writable by group or
    # other, and must belong to the account the session is for or to root, as
    # sshd accepts a key file root provisioned. Without that a local user who can
    # write anywhere in a home directory can plant a key there and log in as its
    # owner.
    #
    # nil means the file is acceptable; anything else is the reason it is not.
    # A path that does not exist is not "insecure", it just authorizes nobody.
    def self.insecure_path_reason(path : String, target_uid : LibC::UidT) : String?
      read_trusted(path, target_uid)[1]
    end

    # The contents of an acceptable file, or why it is refused; neither for a
    # file that is not there. The file is opened once, and both the checks and
    # the read use that descriptor, so it cannot be swapped between them.
    private def self.read_trusted(path : String, target_uid : LibC::UidT) : {String?, String?}
      io = SafeOpen.read_only(path)
      if io.is_a?(Errno)
        return {nil, nil} if io == Errno::ENOENT || io == Errno::ENOTDIR
        return {nil, "#{path} is a symbolic link"} if io == Errno::ELOOP
        return {nil, "cannot open #{path}: #{io.message}"}
      end

      begin
        if reason = permission_reason(path, io.info, target_uid)
          {nil, reason}
        else
          read_capped(path, io)
        end
      ensure
        io.close
      end
    rescue ex : File::Error | IO::Error
      {nil, "cannot read #{path}: #{ex.message}"}
    end

    # Bounded by the bytes actually read, not by the size `fstat` reported, so a
    # file that grows while it is read is refused like any other oversized one.
    # Returns the contents or why they are refused.
    def self.read_capped(path : String, io : IO) : {String?, String?}
      buffer = IO::Memory.new
      if IO.copy(io, buffer, MAX_FILE_BYTES + 1) > MAX_FILE_BYTES
        return {nil, "#{path} is larger than #{MAX_FILE_BYTES} bytes"}
      end

      contents = buffer.to_s
      if contents.each_line.any? { |line| line.bytesize > MAX_LINE_BYTES }
        return {nil, "#{path} has a line longer than #{MAX_LINE_BYTES} bytes"}
      end
      {contents, nil}
    end

    # `file` is the open descriptor's own stat. The directories are looked up by
    # path: only their owner, root, or anyone these checks refuse can swap them.
    private def self.permission_reason(path : String, file : File::Info, target_uid : LibC::UidT) : String?
      dir_path = File.dirname(path)
      dir = File.info?(dir_path)
      home_path = File.dirname(dir_path)
      home = File.info?(home_path)

      return "#{dir_path} is not a directory" unless dir && dir.directory?
      return "#{path} is not a regular file" unless file.file?

      reason = writable_reason(dir_path, dir) || writable_reason(path, file)
      return reason if reason

      if home && home.directory?
        reason = writable_reason(home_path, home)
        return reason if reason
      end

      ownership_reason(path, dir_path, file, dir, target_uid)
    end

    # A path other users can write to is a path they can plant a key in. A
    # directory with the sticky bit is the exception: it stops them from
    # replacing the entry that is already there, which is what makes /tmp work.
    private def self.writable_reason(path : String, info : File::Info) : String?
      return unless writable_by_others?(info)
      return if info.directory? && sticky?(info)
      "#{path} is writable by group or other"
    end

    # The key file and its .age directory have to belong to the account the
    # session is for, or to root for a key the administrator provisioned. The
    # owner of the home directory is deliberately not accepted in their place:
    # two accounts can share an attacker-owned home, and a key planted there
    # would then authorize a session as the other account.
    private def self.ownership_reason(path : String, dir_path : String, file : File::Info, dir : File::Info, target_uid : LibC::UidT) : String?
      expected = [target_uid.to_s, "0"]
      return if expected.includes?(file.owner_id) && expected.includes?(dir.owner_id)
      "#{path} or #{dir_path} is not owned by the account it is read for"
    end

    private def self.writable_by_others?(info : File::Info) : Bool
      (info.permissions.value & GROUP_OR_WORLD_WRITE) != 0
    end

    # The sticky bit keeps other users from replacing an entry in a directory
    # they can write to, which is what makes a /tmp-like directory usable.
    private def self.sticky?(info : File::Info) : Bool
      (info.flags.value & File::Flags::Sticky.value) != 0
    end

    # The key on one file line, or nil when the line carries no key.
    private def self.key_on(line : String) : String?
      line = line.strip
      return if line.empty? || line.starts_with?('#')

      if comment = line.index('#')
        line = line[0, comment].strip
      end
      line.empty? ? nil : line
    end

    # The public-key bytes `text` decodes to, or nil when it is not a
    # well-formed age1pq public key (a classical key, a wrong HRP, a wrong size,
    # a bad checksum or an oversized string).
    private def self.decode_public_key(text : String) : Bytes?
      Crypto::PQKey.parse_public(text)
    rescue Error
      nil
    end
  end
end
