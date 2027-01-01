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
    #
    # The file is on the account's home, which can be a hung mount, so the
    # lookups run on a helper thread (`Server::Blocking`). Raises
    # `Server::Blocking::Failure` when they do not finish, or cannot be started:
    # the caller refuses the login. `closed` ends the wait early. `local` says
    # the account is one the local files name, so the read may use a reserved
    # helper (see `Server::Blocking::Pool#call`).
    def self.authorized?(path : String, pubkey_str : String, target_uid : LibC::UidT,
                         closed : Proc(Bool) = Server::Blocking::NEVER_CLOSED,
                         pool : Server::Blocking::Pool = Server::Blocking.pool,
                         work : LibBlocking::Work = FETCH,
                         local : Bool = false) : Bool
      contents, reason = read_trusted(path, target_uid, closed, pool, work, local)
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

    # The mode and owner of a file, as stat reports them.
    private record Meta, mode : UInt32, uid : UInt32 do
      def directory? : Bool
        (mode & 0o170000) == 0o040000
      end

      def file? : Bool
        (mode & 0o170000) == 0o100000
      end

      def sticky? : Bool
        (mode & 0o1000) != 0
      end

      def writable_by_others? : Bool
        (mode & GROUP_OR_WORLD_WRITE) != 0
      end
    end

    # What the helper found: the opened file's stat and contents, and the stat
    # of its directory and of that directory's parent (nil when absent). The
    # errors are errno values, 0 for none.
    private record Fetched, open_errno : Int32, fstat_errno : Int32, file : Meta,
      dir : Meta?, home : Meta?, dir_errno : Int32, home_errno : Int32, read_errno : Int32, content : Bytes

    # What the helper thread leaves in its output, followed by the file bytes.
    # Every number is one it read from stat or errno.
    lib LibFetch
      struct Header
        open_errno : Int32
        fstat_errno : Int32
        file_mode : UInt32
        file_uid : UInt32
        dir_error : Int32
        dir_mode : UInt32
        dir_uid : UInt32
        home_error : Int32
        home_mode : UInt32
        home_uid : UInt32
        read_errno : Int32
        content_len : Int32
      end
    end

    # The helper's work: open the file the way `SafeOpen` does (flags in arg),
    # stat it and the two directories, and, for a regular file, read up to arg2
    # bytes. Raw libc calls only. in: the three paths, NUL-terminated one after
    # the other. The permission rules are not applied here, so that they stay
    # ordinary Crystal in one place.
    def self.fetch_work(job : LibBlocking::Job*) : Nil
      path = job.value.in_ptr
      dir = path + (LibC.strlen(path.as(LibC::Char*)) &+ 1)
      home = dir + (LibC.strlen(dir.as(LibC::Char*)) &+ 1)
      cap = job.value.arg2.to_i32!
      answer = Server::Blocking.allocate(sizeof(LibFetch::Header) &+ cap)
      if answer.null?
        job.value.status = Errno::ENOMEM.value
        return
      end
      header = answer.as(LibFetch::Header*)
      Intrinsics.memset(answer.as(Void*), 0_u8, UInt64.new(sizeof(LibFetch::Header)), false)
      stat = uninitialized LibC::Stat

      fd = LibC.open(path.as(LibC::Char*), job.value.arg.to_i32!)
      if fd < 0
        header.value.open_errno = Errno.value.value
      elsif LibC.fstat(fd, pointerof(stat)) != 0
        header.value.fstat_errno = Errno.value.value
      else
        header.value.file_mode = stat.st_mode.to_u32!
        header.value.file_uid = stat.st_uid.to_u32!
        header.value.dir_error = stat_error(dir, pointerof(stat))
        header.value.dir_mode = stat.st_mode.to_u32!
        header.value.dir_uid = stat.st_uid.to_u32!
        header.value.home_error = stat_error(home, pointerof(stat))
        header.value.home_mode = stat.st_mode.to_u32!
        header.value.home_uid = stat.st_uid.to_u32!

        # Only a regular file is read: a device or a FIFO is refused anyway.
        if (header.value.file_mode & 0o170000) == 0o100000
          content = answer + sizeof(LibFetch::Header)
          length = 0
          while length < cap
            count = LibC.read(fd, (content + length).as(Void*), LibC::SizeT.new(cap &- length))
            if count < 0
              header.value.read_errno = Errno.value.value
              break
            end
            break if count == 0
            length &+= count.to_i32!
          end
          header.value.content_len = length
        end
      end
      LibC.close(fd) if fd >= 0
      Server::Blocking.set_output(job, answer, sizeof(LibFetch::Header) &+ header.value.content_len)
      job.value.status = 0
    end

    FETCH = ->fetch_work(LibBlocking::Job*)

    # 0 when `path` could be stat'ed (the result is in `stat`), -1 when it is
    # not there, else the errno. The same split `File.info?` makes.
    def self.stat_error(path : Pointer(UInt8), stat : Pointer(LibC::Stat)) : Int32
      return 0 if LibC.stat(path.as(LibC::Char*), stat) == 0
      stat.value = LibC::Stat.new
      error = Errno.value.value
      absent = error == Errno::ENOENT.value || error == Errno::ENOTDIR.value || error == Errno::ENAMETOOLONG.value
      absent ? -1 : error
    end

    private def self.fetch(path : String, target_uid : LibC::UidT, closed : Proc(Bool),
                           pool : Server::Blocking::Pool, work : LibBlocking::Work, local : Bool) : Fetched
      dir_path = File.dirname(path)
      home_path = File.dirname(dir_path)
      input = Bytes.new(path.bytesize + dir_path.bytesize + home_path.bytesize + 3)
      offset = 0
      {path, dir_path, home_path}.each do |text|
        text.to_slice.copy_to(input + offset)
        offset += text.bytesize + 1
      end

      # A stuck home is charged to the account whose key file it holds: the
      # resolved uid, the same subject the account's other lookups use.
      outcome = pool.call("uid:#{target_uid}", work, input, SafeOpen::FLAGS.to_i64, (MAX_FILE_BYTES + 1).to_i64, closed, local: local, subject: target_uid.to_s)
      Server::Blocking.require_done(outcome, "read of the key file", path)
      unless outcome.status == 0 && outcome.data.size >= sizeof(LibFetch::Header)
        raise Server::Blocking::Failure.new("the key file could not be read")
      end

      header = outcome.data.to_unsafe.as(LibFetch::Header*).value
      Fetched.new(
        header.open_errno, header.fstat_errno,
        Meta.new(header.file_mode, header.file_uid),
        header.dir_error == 0 ? Meta.new(header.dir_mode, header.dir_uid) : nil,
        header.home_error == 0 ? Meta.new(header.home_mode, header.home_uid) : nil,
        header.dir_error, header.home_error, header.read_errno,
        outcome.data[sizeof(LibFetch::Header), header.content_len],
      )
    end

    private def self.errno_text(code : Int32) : String
      Errno.new(code).message
    end

    # The contents of an acceptable file, or why it is refused; neither for a
    # file that is not there. The file is opened once, and both the checks and
    # the read use that descriptor, so it cannot be swapped between them.
    private def self.read_trusted(path : String, target_uid : LibC::UidT,
                                  closed : Proc(Bool) = Server::Blocking::NEVER_CLOSED,
                                  pool : Server::Blocking::Pool = Server::Blocking.pool,
                                  work : LibBlocking::Work = FETCH,
                                  local : Bool = false) : {String?, String?}
      fetched = fetch(path, target_uid, closed, pool, work, local)

      if (code = fetched.open_errno) != 0
        return {nil, nil} if code == Errno::ENOENT.value || code == Errno::ENOTDIR.value
        return {nil, "#{path} is a symbolic link"} if code == Errno::ELOOP.value
        return {nil, "cannot open #{path}: #{errno_text(code)}"}
      end
      if (code = fetched.fstat_errno) != 0
        return {nil, "cannot read #{path}: #{errno_text(code)}"}
      end

      if reason = permission_reason(path, fetched, target_uid)
        return {nil, reason}
      end
      if (code = fetched.read_errno) != 0
        return {nil, "cannot read #{path}: #{errno_text(code)}"}
      end
      capped_contents(path, fetched.content)
    end

    # Bounded by the bytes actually read, not by the size `fstat` reported, so a
    # file that grows while it is read is refused like any other oversized one.
    # Returns the contents or why they are refused.
    def self.read_capped(path : String, io : IO) : {String?, String?}
      buffer = IO::Memory.new
      IO.copy(io, buffer, MAX_FILE_BYTES + 1)
      capped_contents(path, buffer.to_slice)
    end

    # `bytes` is at most one byte over the cap, which is what tells.
    private def self.capped_contents(path : String, bytes : Bytes) : {String?, String?}
      if bytes.size > MAX_FILE_BYTES
        return {nil, "#{path} is larger than #{MAX_FILE_BYTES} bytes"}
      end

      contents = String.new(bytes)
      if contents.each_line.any? { |line| line.bytesize > MAX_LINE_BYTES }
        return {nil, "#{path} has a line longer than #{MAX_LINE_BYTES} bytes"}
      end
      {contents, nil}
    end

    # The directories were looked up by path: only their owner, root, or anyone
    # these checks refuse can swap them.
    private def self.permission_reason(path : String, fetched : Fetched, target_uid : LibC::UidT) : String?
      dir_path = File.dirname(path)
      home_path = File.dirname(dir_path)
      # A directory that cannot be examined at all is an error, not an absence.
      if fetched.dir_errno > 0
        return "cannot read #{path}: cannot examine #{dir_path}: #{errno_text(fetched.dir_errno)}"
      end
      if fetched.home_errno > 0
        return "cannot read #{path}: cannot examine #{home_path}: #{errno_text(fetched.home_errno)}"
      end
      dir = fetched.dir
      home = fetched.home
      file = fetched.file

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
    private def self.writable_reason(path : String, info : Meta) : String?
      return unless info.writable_by_others?
      return if info.directory? && info.sticky?
      "#{path} is writable by group or other"
    end

    # The key file and its .age directory have to belong to the account the
    # session is for, or to root for a key the administrator provisioned. The
    # owner of the home directory is deliberately not accepted in their place:
    # two accounts can share an attacker-owned home, and a key planted there
    # would then authorize a session as the other account.
    private def self.ownership_reason(path : String, dir_path : String, file : Meta, dir : Meta, target_uid : LibC::UidT) : String?
      expected = [target_uid.to_u32!, 0_u32]
      return if expected.includes?(file.uid) && expected.includes?(dir.uid)
      "#{path} or #{dir_path} is not owned by the account it is read for"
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
