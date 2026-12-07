module AgeSh
  # Fork, set user credentials, and exec the target user's shell.
  # The child process must call execve immediately — no Crystal runtime after fork.
  module UserSession
    # Fallback PATH when neither the client nor the server environment supplies one.
    DEFAULT_PATH = "/usr/local/bin:/usr/bin:/bin"

    # Written to fd 2 by the forked child when it cannot drop privileges. Both
    # values are built before the fork, so the child only calls write(2).
    PRIVILEGE_DROP_FAILED      = "agesh: failed to drop privileges\n"
    PRIVILEGE_DROP_FAILED_SIZE = PRIVILEGE_DROP_FAILED.bytesize

    # Spawn a shell session with an explicit master_fd (caller allocates PTY).
    # Returns child_pid.
    #
    # All Crystal heap allocations (strings, arrays, hashes) are done in the
    # PARENT before fork so the child can go straight to execve using only
    # raw LibC calls. Crystal's GC is not fork-safe.
    def self.spawn_with_master(
      master_fd : Int32,
      slave_path : String,
      user_info : UserInfo,
      term_type : String,
      rows : UInt32,
      cols : UInt32,
      env : Hash(String, String) = {} of String => String,
    ) : Int32
      # --- PARENT: build all C data before fork ---
      shell_str = user_info.shell || "/bin/sh"
      home_str = user_info.home || "/"
      child_env = build_env(user_info, term_type, env)
      envp = child_env.to_unsafe
      c_argv = [shell_str.to_unsafe, Pointer(UInt8).null] # null-terminated argv
      max_fd = ChildFds.max_open_fds
      # Clamp in the parent: a checked UInt32 -> UInt16 conversion inside the
      # child would raise with the GC in a non-fork-safe process.
      ws = PTY::Winsize.new(PTY.clamp_dimension(rows), PTY.clamp_dimension(cols))
      # An empty home directory means "stay in the server's cwd", so the child
      # gets a null pointer there instead of deciding with String#empty?.
      home_cstr = home_str.empty? ? Pointer(UInt8).null : home_str.to_unsafe

      # O_NOCTTY matters: the server usually runs without a controlling terminal
      # (daemon, systemd), and then a plain open() would make this pty the
      # server's own controlling terminal. The child's TIOCSCTTY would fail with
      # EPERM, the child would _exit(1), and every shell session would die
      # before it printed a prompt.
      slave_fd = LibC.open(slave_path, LibC::O_RDWR | LibC::O_NOCTTY | LibC::O_CLOEXEC)
      raise Error.new("Failed to open slave PTY: #{Errno.value}") if slave_fd < 0

      pid = LibC.fork
      if pid < 0
        errno = Errno.value
        LibC.close(slave_fd)
        raise Error.new("fork failed: #{errno}")
      end

      if pid == 0
        # === CHILD PROCESS — no Crystal GC calls past this point ===
        {% if flag?(:linux) %}
          # Die with the parent if it crashes (SIGKILL = 9). prctl is Linux-only.
          LibC.prctl(LibC::PR_SET_PDEATHSIG, 9_u64)
        {% end %}

        LibC.setsid
        ret = LibC.ioctl(slave_fd, LibC::TIOCSCTTY, 0)
        LibC._exit(1) if ret < 0

        # `ws` was built and clamped in the parent, so this is a plain ioctl.
        LibC.ioctl(slave_fd, LibC::TIOCSWINSZ, pointerof(ws).as(Void*))

        LibC.dup2(slave_fd, 0)
        LibC.dup2(slave_fd, 1)
        LibC.dup2(slave_fd, 2)
        ChildFds.close_inherited(max_fd)

        # Privilege drop only works if running as root; skip if already the target user.
        drop_privileges(user_info)

        # A home directory the user cannot enter is fatal: the shell would
        # otherwise run in the server's cwd, in the wrong place with the wrong
        # permissions. The umask is inherited verbatim, so set a sane one.
        LibC.umask(0o022)
        LibC._exit(1) if !home_cstr.null? && LibC.chdir(home_cstr) < 0

        # Crystal's runtime ignores SIGPIPE and an ignored disposition survives
        # execve, which turns `cmd | head` into EPIPE noise instead of a dead writer.
        LibC.signal(LibC::SIGPIPE, LibC::SIG_DFL)

        LibC.execve(shell_str, c_argv.to_unsafe, envp)
        LibC._exit(127)
      else
        # === PARENT PROCESS ===
        LibC.close(slave_fd)
        Logger.debug("Child process spawned: pid=#{pid}")
        pid
      end
    end

    # Drop to the target user's uid/gid. Only works when running as root;
    # a no-op when the server is already the target user.
    # LibC-only: safe to call in the forked child before execve.
    def self.drop_privileges(user_info : UserInfo) : Nil
      return unless LibC.getuid == 0

      LibC._exit(1) if LibC.setgid(user_info.gid) < 0
      LibC._exit(1) if LibC.initgroups(user_info.username, user_info.gid) < 0
      return if LibC.setuid(user_info.uid) >= 0

      # The child has no logging left after the fork, so the failure goes
      # straight to stderr: the user would otherwise see a session that exits
      # with no explanation.
      LibC.write(2, PRIVILEGE_DROP_FAILED.to_unsafe, PRIVILEGE_DROP_FAILED_SIZE)
      LibC._exit(1)
    end

    # Wait for a child process to exit. Returns the raw wait status.
    #
    # Crystal traps SIGCHLD for the whole process and reaps every child with
    # waitpid(-1, WNOHANG), including the ones this server forks itself, so a
    # plain waitpid(pid) usually loses that race: it returns -1/ECHILD, leaves
    # the status at 0, and a failing command is reported as a success. The
    # channel Crystal keeps for its own children reports the status whether the
    # child was reaped before or after this call.
    def self.wait(pid : Int32) : Int32
      Crystal::System::SignalChildHandler.wait(pid).receive
    end

    # Extract exit code from raw waitpid status (POSIX macro equivalents).
    def self.exit_code(status : Int32) : Int32
      if (status & 0x7f) == 0       # WIFEXITED
        (status >> 8) & 0xff        # WEXITSTATUS
      elsif (status & 0x7f) != 0x7f # WIFSIGNALED
        128 + (status & 0x7f)       # 128 + WTERMSIG
      else
        1
      end
    end

    # Build the child's environment for execve.
    # Kept public so ExecSession can reuse it for command mode.
    # The returned Env owns the C strings as well as the pointers into them.
    def self.build_env(user_info : UserInfo, term_type : String = "", extra : Hash(String, String) = {} of String => String) : Env
      base = {
        "TERM"    => term_type,
        "HOME"    => user_info.home || "/",
        "USER"    => user_info.username,
        "LOGNAME" => user_info.username,
        "SHELL"   => user_info.shell || "/bin/sh",
        "PATH"    => ENV["PATH"]? || DEFAULT_PATH,
        "LANG"    => ENV["LANG"]? || "en_US.UTF-8",
      }

      base.merge!(extra)

      Env.new(base.map { |k, v| "#{k}=#{v}" })
    end

    # A C environment block: the "KEY=VALUE" strings plus the null-terminated
    # pointer array execve reads. The pointers aim into `strings`, so the object
    # has to stay reachable until execve has run.
    class Env
      getter strings : Array(String)
      getter pointers : Array(Pointer(UInt8))

      def initialize(@strings : Array(String))
        @pointers = @strings.map(&.to_unsafe)
        @pointers << Pointer(UInt8).null
      end

      def to_unsafe : Pointer(Pointer(UInt8))
        @pointers.to_unsafe
      end

      # Value of the first KEY= entry, nil when KEY is not set.
      def []?(key : String) : String?
        prefix = "#{key}="
        @strings.each do |entry|
          return entry[prefix.size..] if entry.starts_with?(prefix)
        end
        nil
      end

      # The PATH the child will actually run with.
      def path : String
        self["PATH"]? || DEFAULT_PATH
      end
    end
  end

  # Information about a system user, resolved from passwd.
  struct UserInfo
    getter username : String
    getter uid : LibC::UidT
    getter gid : LibC::GidT
    getter home : String?
    getter shell : String?

    def initialize(@username : String, @uid, @gid, @home : String?, @shell : String?)
    end

    # Look up a user by username from the system passwd database.
    def self.lookup(username : String) : UserInfo?
      pwd = LibC.getpwnam(username)
      return unless pwd

      home = pwd.value.pw_dir.null? ? nil : String.new(pwd.value.pw_dir)
      shell = pwd.value.pw_shell.null? ? nil : String.new(pwd.value.pw_shell)

      new(username, pwd.value.pw_uid, pwd.value.pw_gid, home, shell)
    end
  end
end
