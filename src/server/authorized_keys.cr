require "age-crystal"

{% if flag?(:linux) %}
  lib LibC
    # Crystal's bindings declare neither openat nor O_DIRECTORY yet. The
    # value is the Linux one; only the descriptor walk, which is Linux-only,
    # uses them.
    O_DIRECTORY = 0o200000

    fun openat(dirfd : Int32, path : Char*, oflag : Int, ...) : Int32
  end
{% end %}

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

    # The walk opens every component of the home path, starting at the root,
    # so its work — and the header that carries its findings — stays bounded:
    # a home named by more components than this is refused, which no real
    # home comes near.
    MAX_WALK_DEPTH = 64

    # The scratch buffer a component name is copied to before it is opened or
    # lstat'ed: component names are not NUL-terminated in the input. PATH_MAX
    # is 4096 on Linux, so a valid path always fits.
    COMPONENT_SCRATCH = 4096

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
    # key file, the .age directory holding it, the home directory it hangs from
    # and every directory above the home must not be writable by group or other,
    # and must belong to the account the session is for or to root, as sshd
    # accepts a key file root provisioned. Without that a local user who can
    # write anywhere in the path can plant a key there and log in as its owner.
    #
    # nil means the file is acceptable; anything else is the reason it is not.
    # A path that does not exist is not "insecure", it just authorizes nobody.
    def self.insecure_path_reason(path : String, target_uid : LibC::UidT) : String?
      read_trusted(path, target_uid)[1]
    end

    # The error code a step reports when it is simply not there: the split
    # `stat_error` makes for a missing path, and what authorizes nobody.
    ABSENT = -1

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

    # What the helper found: the opened file's stat and contents, the stat of
    # its directory, and the walk of the home path. The errors are errno
    # values, 0 for none, `ABSENT` for a step not there.
    private record Fetched, open_errno : Int32, fstat_errno : Int32, file : Meta,
      dir : Meta?, dir_error : Int32, walk : Walk, read_errno : Int32, content : Bytes

    # The walk of the home path: the errno of the component that stopped it
    # (0 for none), that component's one-based index in the home path (0 for
    # none), and the mode and owner of every component it opened, in walk
    # order.
    private record Walk, error_index : Int32, error : Int32, components : Array(Meta)

    # What the helper thread leaves in its output, followed by the file bytes.
    # Every number is one it read from stat or errno.
    lib LibFetch
      # The mode and owner of one component of the home the walk opened.
      struct Step
        mode : UInt32
        uid : UInt32
      end

      struct Header
        open_errno : Int32
        fstat_errno : Int32
        file_mode : UInt32
        file_uid : UInt32
        dir_error : Int32
        dir_mode : UInt32
        dir_uid : UInt32
        read_errno : Int32
        content_len : Int32
        # The walk of the home path: `walk_depth` components were opened,
        # `walk_error` is the errno of the component that stopped it (0 for
        # none) and `walk_error_index` its one-based index in the home path
        # (0 for none). `walk` holds the mode and owner of every opened
        # component, in walk order.
        walk_depth : Int32
        walk_error_index : Int32
        walk_error : Int32
        walk : Step[MAX_WALK_DEPTH]
      end
    end

    # What the helper's work is: the descriptor walk opens every component of
    # the home path, starting at the root, then `.age` and the key file inside
    # it, each relative to the descriptor of the directory before, so a link
    # planted at any component is refused instead of followed, and the checks
    # below bind to the very inodes the walk opened. Raw libc calls only. in:
    # the three paths, NUL-terminated one after the other. The permission
    # rules are not applied here, so that they stay ordinary Crystal in one
    # place.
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
      # A component name is not NUL-terminated in the input, so each one is
      # copied to this buffer before it is opened or lstat'ed.
      scratch = LibC.malloc(LibC::SizeT.new(COMPONENT_SCRATCH)).as(UInt8*)
      if scratch.null?
        Server::Blocking.set_output(job, answer, sizeof(LibFetch::Header))
        job.value.status = Errno::ENOMEM.value
        return
      end

      {% if flag?(:linux) %}
        # O_PATH would not do for any component: each descriptor has to serve
        # as the dirfd of the open of the component below it, which an O_PATH
        # descriptor cannot. The walk starts at the root: its descriptor is
        # the dirfd of the first component of the home, so the walk never
        # resolves anything against the working directory.
        scratch[0] = '/'.ord.to_u8
        scratch[1] = 0_u8
        prev_fd = LibC.openat(LibC::AT_FDCWD, scratch.as(LibC::Char*), WALK_DIR_FLAGS)
        root_errno = 0
        if prev_fd < 0
          root_errno = Errno.value.value
        end

        index = 0
        error = 0
        error_index = 0
        ptr = home
        while root_errno == 0
          while ptr.value == '/'.ord.to_u8
            ptr += 1
          end
          break if ptr.value == 0_u8
          start = ptr
          while (ptr.value != 0_u8) && (ptr.value != '/'.ord.to_u8)
            ptr += 1
          end
          length = (ptr - start).to_i32!
          index &+= 1
          if index > MAX_WALK_DEPTH
            error = Errno::ERANGE.value
            error_index = index
            break
          elsif length > COMPONENT_SCRATCH - 1
            error = Errno::ENAMETOOLONG.value
            error_index = index
            break
          end
          Intrinsics.memcpy(scratch.as(Void*), start.as(Void*), UInt64.new(length), false)
          scratch[length] = 0_u8
          fd = LibC.openat(prev_fd, scratch.as(LibC::Char*), WALK_DIR_FLAGS)
          if fd < 0
            open_errno = Errno.value.value
            if open_errno == Errno::ENOTDIR.value
              # O_NOFOLLOW with O_DIRECTORY answers ENOTDIR to a link too, so
              # lstat the component's absolute path prefix — the working
              # directory plays no part in it — to tell the link, the swap
              # this walk exists to refuse, from a plain non-directory, and
              # report it as ELOOP the way `.age` is. A prefix longer than
              # the buffer cannot be told apart and stays ENOTDIR.
              prefix = ((start - home).to_i32!) &+ length
              if prefix <= COMPONENT_SCRATCH - 1
                Intrinsics.memcpy(scratch.as(Void*), home.as(Void*), UInt64.new(prefix), false)
                scratch[prefix] = 0_u8
                if LibC.lstat(scratch.as(LibC::Char*), pointerof(stat)) == 0 &&
                   (stat.st_mode & LibC::S_IFMT) == LibC::S_IFLNK
                  open_errno = Errno::ELOOP.value
                end
              end
            end
            error = open_error(open_errno, keep_enotdir: true)
            error_index = index
            break
          end
          fstat_failed = LibC.fstat(fd, pointerof(stat)) != 0
          fstat_errno = Errno.value.value
          if fstat_failed
            LibC.close(fd)
            error = fstat_errno
            error_index = index
            break
          end
          step = header.value.walk[index - 1]
          step.mode = stat.st_mode.to_u32!
          step.uid = stat.st_uid.to_u32!
          header.value.walk[index - 1] = step
          LibC.close(prev_fd) if prev_fd >= 0
          prev_fd = fd
        end

        if root_errno != 0
          header.value.walk_error = open_error(root_errno, keep_enotdir: true)
        elsif error != 0
          header.value.walk_depth = index > 0 ? index - 1 : 0
          header.value.walk_error = error
          header.value.walk_error_index = error_index
        else
          header.value.walk_depth = index
        end

        if error == 0 && root_errno == 0
          dir_fd = LibC.openat(prev_fd, last_component(dir).as(LibC::Char*), WALK_DIR_FLAGS)
          if dir_fd < 0
            # ENOTDIR stays an error here: the name exists but is not a
            # directory, which is a refusal rather than an absence.
            header.value.dir_error = open_error(Errno.value.value, keep_enotdir: true)
          elsif LibC.fstat(dir_fd, pointerof(stat)) != 0
            header.value.dir_error = Errno.value.value
          else
            header.value.dir_mode = stat.st_mode.to_u32!
            header.value.dir_uid = stat.st_uid.to_u32!

            fd = LibC.openat(dir_fd, last_component(path).as(LibC::Char*), job.value.arg.to_i32!)
            if fd < 0
              header.value.open_errno = open_error(Errno.value.value)
            elsif LibC.fstat(fd, pointerof(stat)) != 0
              header.value.fstat_errno = Errno.value.value
            else
              header.value.file_mode = stat.st_mode.to_u32!
              header.value.file_uid = stat.st_uid.to_u32!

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
          end
          LibC.close(dir_fd) if dir_fd >= 0
        end
        LibC.close(prev_fd) if prev_fd >= 0
      {% else %}
        # Without openat the components have to be examined by path. Every
        # component prefix of the home is lstat'ed: a link at any of them is
        # refused with the ELOOP the descriptor walk's O_NOFOLLOW returns
        # there, and the mode and owner of every component that is there and
        # not a link is recorded for the permission checks below. The final
        # open carries O_NOFOLLOW, so a link planted at the key file is
        # refused too. Swapping a component between the lstat and the open is
        # a race this fallback cannot close; the descriptor walk, which binds
        # every check to an opened inode, is the Linux-only answer (see
        # PROTOCOL.md).
        index = 0
        error = 0
        error_index = 0
        ptr = home
        loop do
          while ptr.value == '/'.ord.to_u8
            ptr += 1
          end
          break if ptr.value == 0_u8
          start = ptr
          while (ptr.value != 0_u8) && (ptr.value != '/'.ord.to_u8)
            ptr += 1
          end
          length = (ptr - start).to_i32!
          index &+= 1
          if index > MAX_WALK_DEPTH
            error = Errno::ERANGE.value
            error_index = index
            break
          end
          # The home path up to and including this component; it is absolute,
          # so the working directory plays no part in the lstat.
          prefix = ((start - home).to_i32!) &+ length
          if prefix > COMPONENT_SCRATCH - 1
            error = Errno::ENAMETOOLONG.value
            error_index = index
            break
          end
          Intrinsics.memcpy(scratch.as(Void*), home.as(Void*), UInt64.new(prefix), false)
          scratch[prefix] = 0_u8
          if LibC.lstat(scratch.as(LibC::Char*), pointerof(stat)) == 0
            if (stat.st_mode.to_u32! & 0o170000) == 0o120000
              error = Errno::ELOOP.value
              error_index = index
              break
            end
            step = header.value.walk[index - 1]
            step.mode = stat.st_mode.to_u32!
            step.uid = stat.st_uid.to_u32!
            header.value.walk[index - 1] = step
          else
            # A component that is simply not there, one whose parent is not a
            # directory, or an error: the walk stops here and the checks
            # below see the absence (which authorizes nobody) or the refusal.
            error = Errno.value.value
            error_index = index
            break
          end
        end

        if error != 0
          header.value.walk_depth = index > 0 ? index - 1 : 0
          header.value.walk_error = open_error(error, keep_enotdir: true)
          header.value.walk_error_index = error_index
        else
          header.value.walk_depth = index
        end

        fd = -1
        if error == 0 && header.value.walk_error == 0
          # The `.age` component: a link there is refused the same way the
          # walk refuses one at any component above it.
          if LibC.lstat(dir.as(LibC::Char*), pointerof(stat)) == 0 &&
             (stat.st_mode.to_u32! & 0o170000) == 0o120000
            header.value.dir_error = Errno::ELOOP.value
          else
            fd = LibC.open(path.as(LibC::Char*), job.value.arg.to_i32!)
            if fd < 0
              header.value.open_errno = open_error(Errno.value.value)
            elsif LibC.fstat(fd, pointerof(stat)) != 0
              header.value.fstat_errno = Errno.value.value
            else
              header.value.file_mode = stat.st_mode.to_u32!
              header.value.file_uid = stat.st_uid.to_u32!
              header.value.dir_error = stat_error(dir, pointerof(stat))
              header.value.dir_mode = stat.st_mode.to_u32!
              header.value.dir_uid = stat.st_uid.to_u32!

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
          end
        end
        LibC.close(fd) if fd >= 0
      {% end %}
      LibC.free(scratch.as(Void*))

      Server::Blocking.set_output(job, answer, sizeof(LibFetch::Header) &+ header.value.content_len)
      job.value.status = 0
    end

    FETCH = ->fetch_work(LibBlocking::Job*)

    # The flags of the directory opens of the walk: O_DIRECTORY makes the
    # kernel refuse anything that is not a directory, O_NOFOLLOW refuses a
    # link planted at the component — the swap this walk exists to refuse —
    # and O_CLOEXEC keeps the descriptors out of the session child.
    {% if flag?(:linux) %}
      WALK_DIR_FLAGS = LibC::O_RDONLY | LibC::O_DIRECTORY | LibC::O_NOFOLLOW | LibC::O_CLOEXEC
    {% end %}

    # The errno of a failed open in the header's terms: `ABSENT` when the name
    # is simply not there, in the sense `stat_error` makes, else the errno.
    # `keep_enotdir` keeps ENOTDIR an error for the opens where the name existing
    # but not a directory is a refusal — the home-component and `.age` opens —
    # rather than an absence.
    private def self.open_error(error : Int32, keep_enotdir : Bool = false) : Int32
      absent = error == Errno::ENOENT.value || error == Errno::ENAMETOOLONG.value ||
               (error == Errno::ENOTDIR.value && !keep_enotdir)
      absent ? ABSENT : error
    end

    # The last component of the NUL-terminated `path`, as a pointer into it:
    # what openat resolves against the descriptor of its parent directory.
    private def self.last_component(path : UInt8*) : UInt8*
      base = path
      index = 0
      while (path + index).value != 0_u8
        base = path + (index &+ 1) if (path + index).value == '/'.ord.to_u8
        index &+= 1
      end
      base
    end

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
      components = Array(Meta).new
      i = 0
      while i < header.walk_depth
        components << Meta.new(header.walk[i].mode, header.walk[i].uid)
        i += 1
      end
      Fetched.new(
        header.open_errno, header.fstat_errno,
        Meta.new(header.file_mode, header.file_uid),
        header.dir_error == 0 ? Meta.new(header.dir_mode, header.dir_uid) : nil,
        header.dir_error,
        Walk.new(header.walk_error_index, header.walk_error, components),
        header.read_errno,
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
      # A relative path names the key file against the server's working
      # directory, not the account's home: a passwd home of "." or "work"
      # would read the server's own .age directory there. Refuse it before
      # the walk opens anything against the cwd.
      return {nil, "#{path} is not an absolute path"} unless path.starts_with?('/')
      fetched = fetch(path, target_uid, closed, pool, work, local)
      dir_path = File.dirname(path)
      home_path = File.dirname(dir_path)

      # The walk goes from the root down the home, then .age, then the file,
      # and the first step that cannot be done ends it: a step that is simply
      # not there authorizes nobody, a broken one is refused.
      if (code = fetched.walk.error) != 0
        return walk_step_error(code, fetched.walk.error_index, home_path, path)
      end
      if (code = fetched.dir_error) != 0
        return dir_step_error(code, path, dir_path)
      end
      if (code = fetched.open_errno) != 0
        return file_step_error(code, path)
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

    # The outcome of a failed home component: a link, a non-directory, or an
    # error; {nil, nil} when the component is simply not there. The component
    # is named by its one-based `index` in the home path.
    private def self.walk_step_error(code : Int32, index : Int32, home_path : String, path : String) : {String?, String?}
      return {nil, nil} if code == ABSENT
      return {nil, "#{home_path} names more than #{MAX_WALK_DEPTH} directories"} if code == Errno::ERANGE.value
      prefix = home_component_prefix(home_path, index)
      return {nil, "#{prefix} is a symbolic link"} if code == Errno::ELOOP.value
      return {nil, "#{prefix} is not a directory"} if code == Errno::ENOTDIR.value
      {nil, "cannot read #{path}: cannot examine #{prefix}: #{errno_text(code)}"}
    end

    # The path of the one-based `index`th component of `home_path` for the
    # refusal messages: its first `index` components, joined.
    private def self.home_component_prefix(home_path : String, index : Int32) : String
      names = home_components(home_path)
      return home_path if index < 1 || index > names.size
      "/" + names.first(index).join("/")
    end

    # The outcome of a failed `.age` open: a link, a non-directory, or an
    # error; {nil, nil} when the directory is simply not there.
    private def self.dir_step_error(code : Int32, path : String, dir_path : String) : {String?, String?}
      return {nil, nil} if code == ABSENT
      return {nil, "#{dir_path} is a symbolic link"} if code == Errno::ELOOP.value
      return {nil, "#{dir_path} is not a directory"} if code == Errno::ENOTDIR.value
      {nil, "cannot read #{path}: cannot examine #{dir_path}: #{errno_text(code)}"}
    end

    # The outcome of a failed key file open: a link or an error, or {nil, nil}
    # when the file is simply not there.
    private def self.file_step_error(code : Int32, path : String) : {String?, String?}
      return {nil, nil} if code == ABSENT
      return {nil, "#{path} is a symbolic link"} if code == Errno::ELOOP.value
      {nil, "cannot open #{path}: #{errno_text(code)}"}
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
      unless contents.valid_encoding?
        return {nil, "#{path} is not valid UTF-8"}
      end
      if contents.each_line.any? { |line| line.bytesize > MAX_LINE_BYTES }
        return {nil, "#{path} has a line longer than #{MAX_LINE_BYTES} bytes"}
      end
      {contents, nil}
    end

    # The checks bind to the very inodes the walk opened by descriptor, so a
    # path swapped after the walk no longer matters. The file, its .age and
    # every component of the home the walk opened must all be directories
    # where the walk says they are (the file the one regular file), and none
    # of them may be writable by group or other.
    private def self.permission_reason(path : String, fetched : Fetched, target_uid : LibC::UidT) : String?
      dir_path = File.dirname(path)
      home_path = File.dirname(dir_path)
      dir = fetched.dir
      file = fetched.file
      walk = fetched.walk
      names = home_components(home_path)

      return "#{dir_path} is not a directory" unless dir && dir.directory?
      return "#{path} is not a regular file" unless file.file?

      walk.components.each_with_index do |meta, i|
        name = component_name(names, i, home_path)
        return "#{name} is not a directory" unless meta.directory?
        if reason = writable_reason(name, meta, sticky_ok: true)
          return reason
        end
      end

      reason = writable_reason(dir_path, dir, sticky_ok: false) ||
               writable_reason(path, file, sticky_ok: false)
      return reason if reason

      ownership_reason(path, dir_path, home_path, file, dir, walk.components, names, target_uid)
    end

    # The components of `home_path`, without the empty pieces a leading or
    # repeated slash would make.
    private def self.home_components(home_path : String) : Array(String)
      home_path.split('/').reject(&.empty?)
    end

    # The path of the zero-based `index`th component of the home: its first
    # `index + 1` names joined, or the whole home for the last one.
    private def self.component_name(names : Array(String), index : Int32, home_path : String) : String
      return home_path if index + 1 >= names.size
      "/" + names.first(index + 1).join("/")
    end

    # A path other users can write to is a path they can plant a key in. A
    # directory with the sticky bit is the exception, but only where it is
    # meant to be: a directory of the home walk, which is what makes /tmp
    # work as a home or a parent of one. The .age directory itself gets no
    # such exemption: nothing legitimate needs the key file's own directory
    # to be writable by others, sticky or not.
    private def self.writable_reason(path : String, info : Meta, sticky_ok : Bool) : String?
      return unless info.writable_by_others?
      return if sticky_ok && info.directory? && info.sticky?
      "#{path} is writable by group or other"
    end

    # The key file, the `.age` directory and every component of the home have
    # to belong to the account the session is for, or to root for a key the
    # administrator provisioned. The home and the directories above it are
    # checked like the two below: whoever owns a directory can replace its
    # entries, so an attacker-owned directory in the path must never be one
    # an account's key is read through — not even when the account's own home
    # is elsewhere. A root-owned sticky home stays acceptable: there the
    # attacker can still create a `.age`, but only one they own, which this
    # check then refuses.
    private def self.ownership_reason(path : String, dir_path : String, home_path : String,
                                      file : Meta, dir : Meta, components : Array(Meta),
                                      names : Array(String), target_uid : LibC::UidT) : String?
      expected = [target_uid.to_u32!, 0_u32]
      components.each_with_index do |meta, i|
        next if expected.includes?(meta.uid)
        return "#{component_name(names, i, home_path)} is not owned by the account it is read for"
      end
      return if expected.includes?(file.uid) && expected.includes?(dir.uid)
      "#{path}, #{dir_path} or #{home_path} is not owned by the account it is read for"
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
