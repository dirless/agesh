require "age-crystal"

module AgeSh
  # Check ~/.age/authorized_keys: one age1... public key per line.
  # Comments (#), blank lines, and inline comments (# after key) are supported.
  module AuthorizedKeys
    AGE_HRP = "age"
    # An age recipient encoding carries an X25519 public key.
    PUBLIC_KEY_BYTES = 32

    # Mode bits that let somebody other than the owner write.
    GROUP_OR_WORLD_WRITE = 0o022

    # Whether `pubkey_str` is authorized by the file at `path`. A missing or
    # unreadable file authorizes nobody, and neither does one that another local
    # user could have written: see `insecure_path_reason`.
    #
    # A line matches when it spells the key exactly (the fast path, and what
    # the client sends) or when it decodes to the same public-key bytes: age
    # keys are bech32, which is case-insensitive, so the same key may be
    # written in either case.
    def self.authorized?(path : String, pubkey_str : String) : Bool
      if reason = insecure_path_reason(path)
        Logger.error("Refusing #{path}: #{reason}")
        return false
      end

      expected = decode_public_key(pubkey_str)

      File.each_line(path) do |line|
        key = key_on(line)
        next unless key

        return true if key == pubkey_str
        return true if expected && decode_public_key(key) == expected
      end
      false
    rescue File::NotFoundError | IO::Error
      false
    end

    # The sshd StrictModes check, applied at read time: the key file and the
    # .age directory holding it must not be writable by group or other, and must
    # belong to the user whose home directory holds them (root and the server's
    # own user are accepted, as sshd accepts root). Without it a local user who
    # can write anywhere in a home directory can plant a key there and log in as
    # its owner.
    #
    # nil means the path is acceptable; anything else is the reason it is not.
    # A path that does not exist is not "insecure", it just authorizes nobody.
    def self.insecure_path_reason(path : String) : String?
      file = File.info?(path)
      return unless file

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

      ownership_reason(path, dir_path, file, dir, home)
    end

    # A path other users can write to is a path they can plant a key in. A
    # directory with the sticky bit is the exception: it stops them from
    # replacing the entry that is already there, which is what makes /tmp work.
    private def self.writable_reason(path : String, info : File::Info) : String?
      return unless writable_by_others?(info)
      return if info.directory? && sticky?(info)
      "#{path} is writable by group or other"
    end

    # The key file and its .age directory have to belong to the account they are
    # read for: the owner of the home directory holding them, root for a key the
    # administrator provisioned, or the user this server itself runs as, which is
    # the only account it can start a session for anyway. A file planted by
    # another local user fails all three.
    private def self.ownership_reason(path : String, dir_path : String, file : File::Info, dir : File::Info, home : File::Info?) : String?
      expected = [LibC.getuid.to_s, "0"]
      expected << home.owner_id if home && home.directory?
      return if expected.includes?(file.owner_id) && expected.includes?(dir.owner_id)
      "#{path} or #{dir_path} is not owned by the user it belongs to"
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
    # well-formed age public key.
    private def self.decode_public_key(text : String) : Bytes?
      hrp, bytes = Age::Bech32.decode(text.strip)
      return unless hrp == AGE_HRP && bytes.size == PUBLIC_KEY_BYTES
      bytes
    rescue Age::Error
      nil
    end
  end
end
