# Consolidated LibC extensions — only declares functions and structs
# that Crystal's stdlib does NOT already provide.

lib LibC
  # PTY functions
  fun posix_openpt(flags : Int32) : Int32
  fun grantpt(fd : Int32) : Int32
  fun unlockpt(fd : Int32) : Int32
  fun ptsname(fd : Int32) : Char*

  # ptsname_r is glibc >= 2.13, Darwin >= 10.13 and FreeBSD; OpenBSD only
  # ships the non-reentrant ptsname.
  {% if flag?(:linux) || flag?(:darwin) || flag?(:freebsd) %}
    fun ptsname_r(fd : Int32, buf : Char*, len : SizeT) : Int32
  {% end %}

  # Socket hangup checks. POLLRDHUP is Linux-only; elsewhere it is zero and
  # only a full hangup or an error is seen.
  struct Pollfd
    fd : Int32
    events : Int16
    revents : Int16
  end

  fun poll(fds : Pollfd*, nfds : ULong, timeout : Int32) : Int32

  POLLERR = 0x0008_i16
  POLLHUP = 0x0010_i16
  {% if flag?(:linux) %}
    POLLRDHUP = 0x2000_i16
  {% else %}
    POLLRDHUP = 0_i16
  {% end %}

  # Process control
  # Crystal declares F_GETFD and F_SETFD but not F_DUPFD, which duplicates a
  # descriptor onto the lowest free number at or above its argument.
  F_DUPFD = 0
  fun setsid : PidT
  fun setgid(gid : GidT) : Int32
  fun setuid(uid : UidT) : Int32
  fun chdir(path : Char*) : Int32
  fun execvp(file : Char*, argv : Char**) : Int32

  # User/group functions
  fun getpwnam(name : Char*) : Passwd*
  fun execve(path : Char*, argv : Char**, envp : Char**) : Int32

  # Terminal functions
  fun tcgetattr(fd : Int32, termios_p : Termios*) : Int32
  fun tcsetattr(fd : Int32, optional_actions : Int32, termios_p : Termios*) : Int32
  fun ioctl(fd : Int32, request : Long, ...) : Int32

  # Per-platform values. The BSD ioctl numbers are the _IO/_IOR/_IOW encoding
  # (IOC_VOID/IOC_OUT/IOC_IN | size << 16 | 't' << 8 | number) over the 8-byte
  # struct winsize, and VTIME is the c_cc[] index of the read timeout. stdlib
  # already defines VMIN, IEXTEN and O_CLOEXEC on every platform below.
  {% if flag?(:linux) %}
    fun prctl(option : Int32, arg : UInt64, ...) : Int32
    fun syscall(number : Long, ...) : Long

    # musl has no close_range wrapper, so it is called by number (the same on
    # x86_64 and aarch64).
    SYS_close_range = 436

    PR_SET_PDEATHSIG =      1
    TIOCSCTTY        = 0x540E
    TIOCGWINSZ       = 0x5413
    TIOCSWINSZ       = 0x5414
    O_NOCTTY         =  0o400
    VTIME            =      5

    # Crystal's bindings do not declare O_DIRECTORY, and its value differs by
    # architecture: arm/arm64 override the generic 0200000 with 040000.
    {% if flag?(:aarch64) || flag?(:arm) %}
      O_DIRECTORY = 0o40000
    {% else %}
      O_DIRECTORY = 0o200000
    {% end %}
  {% elsif flag?(:darwin) %}
    TIOCSCTTY  = 0x20007461 # _IO('t', 97)
    TIOCGWINSZ = 0x40087468 # _IOR('t', 104, struct winsize)
    TIOCSWINSZ = 0x80087467 # _IOW('t', 103, struct winsize)
    VTIME      =         17 # VMIN is 16
    O_NOCTTY   =    0x20000
  {% elsif flag?(:freebsd) || flag?(:openbsd) %}
    TIOCSCTTY  = 0x20007461 # _IO('t', 97)
    TIOCGWINSZ = 0x40087468 # _IOR('t', 104, struct winsize)
    TIOCSWINSZ = 0x80087467 # _IOW('t', 103, struct winsize)
    VTIME      =         17 # VMIN is 16
    O_NOCTTY   =     0x8000
  {% end %}
end

# Pty module uses LibC constants already defined by Crystal
module AgeSh
  module PTY
    O_RDWR = LibC::O_RDWR

    # Long enough for /dev/ttys000 and for Darwin's TIOCPTYGNAME buffer.
    PTSNAME_BUFFER_SIZE = 128

    struct Winsize
      property ws_row : UInt16
      property ws_col : UInt16
      property ws_xpixel : UInt16
      property ws_ypixel : UInt16

      def initialize(@ws_row = 24_u16, @ws_col = 80_u16, @ws_xpixel = 0_u16, @ws_ypixel = 0_u16)
      end
    end

    def self.allocate : {Int32, String}
      master_fd = LibC.posix_openpt(O_RDWR | LibC::O_NOCTTY | LibC::O_CLOEXEC)
      raise Error.new("posix_openpt failed: #{Errno.value}") if master_fd < 0

      if LibC.grantpt(master_fd) < 0
        LibC.close(master_fd)
        raise Error.new("grantpt failed: #{Errno.value}")
      end

      if LibC.unlockpt(master_fd) < 0
        LibC.close(master_fd)
        raise Error.new("unlockpt failed: #{Errno.value}")
      end

      begin
        slave_path = slave_name(master_fd)
      rescue ex
        LibC.close(master_fd)
        raise ex
      end
      Logger.debug("PTY allocated: master=#{master_fd} slave=#{slave_path}")

      {master_fd, slave_path}
    end

    {% if flag?(:linux) || flag?(:darwin) || flag?(:freebsd) %}
      # ptsname_r writes into our own buffer, so two sessions allocating a PTY
      # at the same time cannot read each other's path.
      private def self.slave_name(master_fd : Int32) : String
        buffer = Bytes.new(PTSNAME_BUFFER_SIZE)
        error = LibC.ptsname_r(master_fd, buffer.to_unsafe, buffer.size)
        raise Error.new("ptsname_r(#{master_fd}) failed: #{Errno.new(error)}") unless error == 0

        checked_slave_path(master_fd, String.new(buffer.to_unsafe))
      end
    {% else %}
      # OpenBSD only has ptsname, whose result is a per-process static buffer.
      private def self.slave_name(master_fd : Int32) : String
        name = LibC.ptsname(master_fd)
        raise Error.new("ptsname(#{master_fd}) failed: #{Errno.value}") if name.null? || name.value == '\0'

        checked_slave_path(master_fd, String.new(name))
      end
    {% end %}

    private def self.checked_slave_path(master_fd : Int32, path : String) : String
      raise Error.new("PTY #{master_fd} has an empty slave path") if path.empty?
      path
    end

    def self.get_winsize(fd : Int32) : Winsize
      ws = Winsize.new
      ret = LibC.ioctl(fd, LibC::TIOCGWINSZ, pointerof(ws).as(Void*))
      raise Error.new("ioctl(TIOCGWINSZ) failed: #{Errno.value}") if ret < 0
      ws
    end

    # Wire and API sizes are UInt32 but a terminal dimension is a UInt16.
    # Values above the range are clamped, never converted with a checked
    # `to_u16`, so a client cannot make that conversion raise in the parent or
    # in the forked child.
    def self.clamp_dimension(value : UInt32) : UInt16
      value > UInt16::MAX ? UInt16::MAX : value.to_u16
    end

    def self.set_winsize(fd : Int32, rows : UInt16, cols : UInt16) : Nil
      ws = Winsize.new(rows, cols)
      ret = LibC.ioctl(fd, LibC::TIOCSWINSZ, pointerof(ws).as(Void*))
      raise Error.new("ioctl(TIOCSWINSZ) failed: #{Errno.value}") if ret < 0
    end

    # Applies an 8-byte window-resize payload (rows then cols, both big-endian
    # UInt32) to a PTY. A shorter payload is ignored and out-of-range sizes are
    # clamped: a resize is advisory, so a malformed frame must not end the
    # session. Returns the applied size, or nil when the payload was ignored.
    def self.apply_resize_payload(fd : Int32, payload : Bytes) : {UInt16, UInt16}?
      return if payload.size < 8
      rows = clamp_dimension(IO::ByteFormat::BigEndian.decode(UInt32, payload[0, 4]))
      cols = clamp_dimension(IO::ByteFormat::BigEndian.decode(UInt32, payload[4, 4]))
      set_winsize(fd, rows, cols)
      {rows, cols}
    end
  end

  module ChildFds
    MAX_FD = 65_536

    # The descriptor range a session's own pipes and PTY stay out of: the
    # forked child duplicates them onto 0, 1 and 2, and dup2 of a descriptor
    # onto itself is a no-op that keeps FD_CLOEXEC, closing the stream at
    # execve. A server started with 0-2 closed would otherwise hand one of
    # those numbers to a pipe or PTY descriptor (issue #158).
    MIN_CHILD_FD = 3

    def self.max_open_fds : Int32
      rlimit = uninitialized LibC::Rlimit
      return MAX_FD unless LibC.getrlimit(LibC::RLIMIT_NOFILE, pointerof(rlimit)) == 0
      rlimit.rlim_cur < MAX_FD ? rlimit.rlim_cur.to_i32 : MAX_FD
    end

    # Moves `fd` above the standard streams' range and returns its new number;
    # a descriptor already at or above MIN_CHILD_FD is returned unchanged.
    # The duplicate keeps the close-on-exec flag of the original, which is
    # closed. Runs in the parent before the fork, where the runtime is safe;
    # raises Error when the descriptor cannot be moved.
    def self.relocate_low(fd : Int32) : Int32
      return fd if fd >= MIN_CHILD_FD

      flags = LibC.fcntl(fd, LibC::F_GETFD)
      raise Error.new("fcntl(F_GETFD) of fd #{fd} failed: #{Errno.value}") if flags < 0

      moved = LibC.fcntl(fd, LibC::F_DUPFD, MIN_CHILD_FD)
      if moved < 0
        raise Error.new("fcntl(F_DUPFD) of fd #{fd} failed: #{Errno.value}")
      end

      if LibC.fcntl(moved, LibC::F_SETFD, flags) < 0
        LibC.close(moved)
        raise Error.new("fcntl(F_SETFD) of fd #{fd} failed: #{Errno.value}")
      end

      LibC.close(fd)
      moved
    end

    # Close every fd above 2 in a forked child. close_range is one syscall and
    # only exists on Linux (5.9 or later); elsewhere, or if it fails at run
    # time, the bounded loop is the only path.
    # Plain LibC calls only: this runs with the parent's GC after fork.
    def self.close_inherited(max_fd : Int32) : Nil
      {% if flag?(:linux) %}
        return if LibC.syscall(LibC::SYS_close_range, 3_u32, UInt32::MAX, 0) == 0
      {% end %}

      fd = 3
      while fd <= max_fd
        LibC.close(fd)
        fd += 1
      end
    end
  end
end

module AgeSh
  module Dumpable
    PR_SET_DUMPABLE = 4
    PR_GET_DUMPABLE = 3

    # Marks the process non-dumpable so a core dump cannot be written and a
    # same-uid process cannot ptrace it or read /proc/PID/mem, which keeps the
    # identity, host and session keys out of reach. Linux only; a no-op
    # elsewhere. Returns false when the call failed.
    #
    # RLIMIT_CORE is deliberately left alone: session children inherit rlimits.
    # The dumpable flag is reset by execve (to 1 for a normal binary, or 0 for
    # a setuid change of credentials), so the user's shell and commands are
    # unaffected, and the forked pre-exec child only lives for a few LibC calls.
    def self.disable : Bool
      {% if flag?(:linux) %}
        LibC.prctl(PR_SET_DUMPABLE, 0_u64) == 0
      {% else %}
        true
      {% end %}
    end

    # Current dumpable flag (1 or 0), or -1 where unsupported.
    def self.current : Int32
      {% if flag?(:linux) %}
        LibC.prctl(PR_GET_DUMPABLE, 0_u64)
      {% else %}
        -1
      {% end %}
    end
  end
end
