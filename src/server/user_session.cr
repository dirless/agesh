module AgeSh
  # Fork, set user credentials, and exec the target user's shell.
  # The child process must call execve immediately: no Crystal runtime after fork.
  module UserSession
    # The PATH of every session, fixed as sshd does it and never taken from the
    # server's own environment (a server started with `sudo -E` would otherwise
    # hand an administrator's writable ~/bin to root sessions).
    DEFAULT_PATH   = "/usr/local/bin:/usr/bin:/bin"
    SUPERUSER_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

    # LANG of a session whose client sends none; never the server's own.
    DEFAULT_LANG = "C.UTF-8"

    # Written to fd 2 by the forked child when it cannot drop privileges. Both
    # values are built before the fork, so the child only calls write(2).
    PRIVILEGE_DROP_FAILED      = "agesh: failed to drop privileges\n"
    PRIVILEGE_DROP_FAILED_SIZE = PRIVILEGE_DROP_FAILED.bytesize

    # Same, for a server that is not root and is asked for a session as somebody
    # else. Without this the child would run as the server's own user, so a key
    # holder would get a shell in an account that is not theirs.
    PRIVILEGE_MISMATCH_FAILED      = "agesh: server is not running as the requested user\n"
    PRIVILEGE_MISMATCH_FAILED_SIZE = PRIVILEGE_MISMATCH_FAILED.bytesize

    # The refusal of a session whose connection is already gone: a child forked
    # for a closed socket would run with nobody to read or write it.
    CONNECTION_CLOSED = "connection closed before the session could start"

    # The only variables a client may set, besides the LC_* locale categories:
    # terminal, locale and time zone settings. Everything else in the session
    # environment comes from the passwd record and the server.
    CLIENT_ENV_KEYS = %w[TERM COLORTERM LANG TZ]
    LOCALE_KEY      = /\ALC_[A-Z_]+\z/

    # A terminal or locale name. No '/', so it can only name an installed entry
    # and never a path.
    CLIENT_ENV_NAME = /\A[A-Za-z0-9][A-Za-z0-9_.@+-]{0,63}\z/

    # A zone name such as Europe/Athens or a POSIX rule, optionally after ':'.
    # The first character rules out an absolute path.
    CLIENT_ENV_ZONE = /\A:?[A-Za-z0-9<][A-Za-z0-9_.+,:<>\/-]{0,127}\z/

    # TERM for a session whose requested terminal type is missing or refused.
    FALLBACK_TERM = "dumb"

    # Session limits, applied in the child before execve. They have to keep a
    # fork bomb or a runaway allocation from taking the machine down without
    # getting in the way of real work: 4 GiB of address space covers shells,
    # editors and compilers, a day of CPU time is plenty for an interactive
    # session, and 1024 processes allows a `make -j8` in a large tree. The hard
    # limit is lowered too, so the session cannot raise them again.
    RLIMIT_AS_BYTES  = 4_u64 * 1024 * 1024 * 1024
    RLIMIT_CPU_SECS  = 24_u64 * 60 * 60
    RLIMIT_NPROC_MAX = 1024_u64

    # Spawn a shell session with an explicit master_fd (caller allocates PTY).
    # Returns child_pid.
    #
    # All Crystal heap allocations (strings, arrays, hashes) are done in the
    # PARENT before fork so the child can go straight to execve using only
    # raw LibC calls. Crystal's GC is not fork-safe.
    #
    # `closed` ends the group and tty lookups early and refuses the session
    # before the fork once the connection is gone.
    def self.spawn_with_master(
      master_fd : Int32,
      slave_path : String,
      user_info : UserInfo,
      term_type : String,
      rows : UInt32,
      cols : UInt32,
      env : Hash(String, String) = {} of String => String,
      closed : Proc(Bool) = Server::Blocking::NEVER_CLOSED,
    ) : Int32
      # --- PARENT: build all C data before fork ---
      shell_str = user_info.shell || "/bin/sh"
      home_str = required_home(user_info)
      child_env = build_env(user_info, term_type, env)
      envp = child_env.to_unsafe
      # A login shell, as sshd starts one: argv[0] is "-" + the shell's base
      # name, while execve still gets the full path. Built before the fork.
      login_name = login_argv0(shell_str)
      c_argv = [login_name.to_unsafe, Pointer(UInt8).null] # null-terminated argv
      max_fd = ChildFds.max_open_fds
      # Clamp in the parent: a checked UInt32 -> UInt16 conversion inside the
      # child would raise with the GC in a non-fork-safe process.
      ws = PTY::Winsize.new(PTY.clamp_dimension(rows), PTY.clamp_dimension(cols))
      # Supplementary groups are resolved here for the same reason: the child
      # may only make non-allocating calls.
      groups = root_groups(user_info, closed)
      parent_pid = LibC.getpid
      check_forking_thread

      # O_NOCTTY matters: the server usually runs without a controlling terminal
      # (daemon, systemd), and then a plain open() would make this pty the
      # server's own controlling terminal. The child's TIOCSCTTY would fail with
      # EPERM, the child would _exit(1), and every shell session would die
      # before it printed a prompt.
      slave_fd = LibC.open(slave_path, LibC::O_RDWR | LibC::O_NOCTTY | LibC::O_CLOEXEC)
      raise Error.new("Failed to open slave PTY: #{Errno.value}") if slave_fd < 0
      # A server started with 0-2 closed would have handed the slave one of
      # those numbers, and the child's dup2 of it onto itself would keep
      # FD_CLOEXEC, closing the session's standard streams at execve.
      slave_fd = ChildFds.relocate_low(slave_fd)

      # grantpt left the terminal owned by the server. A server that is going to
      # drop privileges hands it to the session user first, or the user cannot
      # reopen their own tty; a session without that does not start.
      if LibC.geteuid == 0
        begin
          assign_terminal(slave_fd, user_info.uid, tty_group_id(local: Server::LocalAccounts.passwd.matches?(user_info.username, user_info.uid), closed: closed, subject: user_info.uid.to_s))
        rescue ex
          LibC.close(slave_fd)
          raise ex
        end
      end

      # The lookups are behind: a connection that went away while they ran
      # gets no child, which would run with nobody on either end of it.
      if closed.call
        LibC.close(slave_fd)
        raise Error.new(CONNECTION_CLOSED)
      end

      pid = LibC.fork
      if pid < 0
        errno = Errno.value
        LibC.close(slave_fd)
        raise Error.new("fork failed: #{errno}")
      end

      if pid == 0
        # === CHILD PROCESS — no Crystal GC calls past this point ===
        # First thing in the child, because the parent may die at any moment.
        die_with_parent(parent_pid)

        setsid_or_die
        ret = LibC.ioctl(slave_fd, LibC::TIOCSCTTY, 0)
        LibC._exit(1) if ret < 0

        # `ws` was built and clamped in the parent, so this is a plain ioctl.
        LibC.ioctl(slave_fd, LibC::TIOCSWINSZ, pointerof(ws).as(Void*))

        dup_or_die(slave_fd, 0)
        dup_or_die(slave_fd, 1)
        dup_or_die(slave_fd, 2)
        ChildFds.close_inherited(max_fd)

        drop_privileges(user_info, groups)
        die_with_parent(parent_pid)
        # The change of uid set the dumpable flag to fs.suid_dumpable. Where that
        # is 1, the user could ptrace this process before the execve and read the
        # server's keys out of it. execve gives the shell a normal flag again.
        LibC._exit(1) unless Dumpable.disable
        apply_rlimits

        # A home directory the user cannot enter is fatal: the shell would
        # otherwise run in the server's cwd, in the wrong place with the wrong
        # permissions. The umask is inherited verbatim, so set a sane one.
        LibC.umask(0o022)
        LibC._exit(1) if LibC.chdir(home_str) < 0

        reset_signals

        LibC.execve(shell_str, c_argv.to_unsafe, envp)
        LibC._exit(127)
      else
        # === PARENT PROCESS ===
        LibC.close(slave_fd)
        # envp and c_argv hold only raw pointers into child_env and
        # login_name, so both objects are named here to keep them reachable
        # until the fork is done: under --release the GC must not reclaim the
        # buffers the child's execve reads.
        Logger.debug("Child process spawned: pid=#{pid} argv0=#{login_name} env=#{child_env.strings.size}")
        pid
      end
    end

    # Make `uid` the owner of the terminal open on `fd`, as sshd does. The group
    # is left as devpts set it: when that is `tty_gid` it may write (mode 0620,
    # for write(1) and wall), otherwise nobody but the owner gets access (0600).
    # Runs in the parent, before the fork. Raises Error when any step fails.
    def self.assign_terminal(fd : Int32, uid : LibC::UidT, tty_gid : LibC::GidT? = tty_group_id) : Nil
      # A gid of -1 tells fchown to keep the current group.
      if LibC.fchown(fd, uid, LibC::GidT::MAX) < 0
        raise Error.new("fchown of the slave PTY failed: #{Errno.value}")
      end

      stat = uninitialized LibC::Stat
      raise Error.new("fstat of the slave PTY failed: #{Errno.value}") if LibC.fstat(fd, pointerof(stat)) < 0

      mode = stat.st_gid == tty_gid ? 0o620 : 0o600
      raise Error.new("fchmod of the slave PTY failed: #{Errno.value}") if LibC.fchmod(fd, mode) < 0
    end

    # The gid of the tty group, nil on a system without one.
    # The name service may block, so this runs on a helper thread too; a lookup
    # that fails or times out is nil, which only keeps the terminal group out of
    # its access. `closed` ends the wait when the connection is gone.
    def self.tty_group_id(pool : Server::Blocking::Pool = Server::Blocking.pool, local : Bool = false,
                          closed : Proc(Bool) = Server::Blocking::NEVER_CLOSED,
                          subject : String? = nil) : LibC::GidT?
      outcome = pool.call("group:tty", Server::Blocking::GROUP_ID, "tty".to_slice, closed: closed, local: local, subject: subject)
      begin
        Server::Blocking.require_done(outcome, "group lookup", "tty")
      rescue Server::Blocking::Failure
        return
      end
      return unless outcome.status == 0 && outcome.data.size == 4
      LibC::GidT.new!(outcome.data.to_unsafe.as(UInt32*).value)
    end

    # Gives the child every signal at its default and none blocked. Both survive
    # execve: Crystal's runtime ignores SIGPIPE, which turns `cmd | head` into
    # EPIPE noise instead of a dead writer, and a server started in the
    # background by a script, or with nohup, has inherited an ignored SIGINT,
    # SIGQUIT or SIGHUP, with which Ctrl-C would do nothing in any session.
    # Child side: raw libc calls only. Numbers that cannot be set just fail.
    def self.reset_signals : Nil
      number = 1
      while number <= 64
        LibC.signal(number, LibC::SIG_DFL)
        number &+= 1
      end
      none = uninitialized LibC::SigsetT
      LibC.sigemptyset(pointerof(none))
      LibC.pthread_sigmask(LibC::SIG_SETMASK, pointerof(none), Pointer(LibC::SigsetT).null)
    end

    # Have the kernel SIGKILL this child when the server dies. Linux clears the
    # setting whenever the credentials change, so it is called again after the
    # privilege drop. A parent that died before the call is only noticed by
    # getppid no longer naming it. LibC-only; prctl is Linux-only.
    def self.die_with_parent(parent_pid : LibC::PidT) : Nil
      {% if flag?(:linux) %}
        LibC.prctl(LibC::PR_SET_PDEATHSIG, 9_u64)
        LibC._exit(1) if LibC.getppid != parent_pid
      {% end %}
    end

    # Puts the forked child in a session and process group of its own, or ends
    # it: setsid(2) fails with EPERM when the child's pid collides with the
    # group id of an existing group whose leader was reaped (issue #166). A
    # child that stays in the server's group cannot be signalled by pid at
    # teardown, so it must not exec. Raw LibC only.
    def self.setsid_or_die : Nil
      LibC._exit(1) if LibC.setsid < 0
    end

    # Duplicates `fd` onto `target` in a forked child, or ends the child: a
    # failed dup2 would leave the session running on the wrong descriptors.
    # Raw LibC only.
    def self.dup_or_die(fd : LibC::Int, target : LibC::Int) : Nil
      LibC._exit(1) if LibC.dup2(fd, target) < 0
    end

    # The user's home directory, without which no session may start: an empty
    # pw_dir used to leave the child in the server's own cwd, which the user was
    # never meant to see and may not even be able to read.
    def self.required_home(user_info : UserInfo) : String
      home = user_info.home
      raise Error.new("User #{user_info.username} has no home directory") if home.nil? || home.empty?
      home
    end

    # Cap the session child. Raw LibC only: this runs after the fork, with the
    # parent's GC in an unknown state. A refused call is not fatal, because a
    # session that could not be limited still beats no session at all.
    def self.apply_rlimits : Nil
      limit = uninitialized LibC::Rlimit
      {% if flag?(:linux) %}
        limit.rlim_cur = RLIMIT_AS_BYTES
        limit.rlim_max = RLIMIT_AS_BYTES
        LibC.setrlimit(LibC::RLIMIT_AS, pointerof(limit))
      {% end %}
      limit.rlim_cur = RLIMIT_CPU_SECS
      limit.rlim_max = RLIMIT_CPU_SECS
      LibC.setrlimit(LibC::RLIMIT_CPU, pointerof(limit))
      limit.rlim_cur = RLIMIT_NPROC_MAX
      limit.rlim_max = RLIMIT_NPROC_MAX
      LibC.setrlimit(LibC::RLIMIT_NPROC, pointerof(limit))
      nil
    end

    # The supplementary groups for `user_info`, or nil when this server does not
    # need to install any: only a server with effective root needs a list, and
    # it needs one for every session, a root session's own included, so the
    # daemon's supplementary groups never leak into it. Effective, not real: a
    # setuid/setgid launch can hold root effective privileges while its real
    # ids name somebody else.
    #
    # A list that cannot be resolved raises, and the session is refused: the
    # child must not fall back to initgroups, which allocates and calls the name
    # service in a process forked from one that has other threads inside it.
    #
    # The one exception is a local account whose getgrouplist call did not
    # finish: see `GroupList.resolve_for_session`.
    #
    # `closed` ends the lookup when the connection is gone; a session that lost
    # its connection is refused rather than forked for a socket nobody reads.
    def self.root_groups(user_info : UserInfo, closed : Proc(Bool) = Server::Blocking::NEVER_CLOSED,
                         pool : Server::Blocking::Pool = Server::Blocking.pool) : GroupList?
      return unless LibC.geteuid == 0
      groups = GroupList.resolve_for_session(user_info, closed, pool)
      return groups if groups
      raise Error.new(CONNECTION_CLOSED) if closed.call
      raise Error.new("cannot resolve the groups of #{Sanitize.text(user_info.username)}")
    end

    # Session children ask the kernel to be killed when the server dies
    # (PR_SET_PDEATHSIG), and Linux counts that as the death of the thread that
    # forked them, not of the process. A fork from any thread but the main one
    # would end its sessions when that thread does.
    PDEATHSIG_LOG = Server::LogThrottle.new(60.seconds)

    # Whether the calling thread is the main one. Where that cannot be told, it
    # is taken to be.
    def self.main_thread? : Bool
      {% if flag?(:linux) && (flag?(:x86_64) || flag?(:aarch64)) %}
        {% number = flag?(:x86_64) ? 186 : 178 %}
        LibC.syscall(LibC::Long.new({{ number }})) == LibC.getpid
      {% else %}
        true
      {% end %}
    end

    # Called in the parent before a fork. Only logs: the session is not worth
    # refusing for a risk the server's own threading would have to create.
    def self.check_forking_thread(log : Server::LogThrottle = PDEATHSIG_LOG) : Nil
      return if main_thread?
      return unless line = log.line("fork", "Forking a session from a thread other than the main one: it will be killed when that thread ends", forensic: true)
      Logger.error(line)
    end

    # Drop to the target user's uid/gid. With effective root this is setgid,
    # setgroups and setuid while the effective uid is still 0, even when the
    # ids already name the target: runs_as? looks at the four ids only, and a
    # root session would otherwise inherit the daemon's supplementary groups.
    # An unprivileged server is only left alone when its real *and* effective
    # ids already name the target, because real ids alone can hide an
    # effective privilege.
    # LibC-only: safe to call in the forked child before execve.
    def self.drop_privileges(user_info : UserInfo, groups : GroupList? = nil) : Nil
      return if runs_as?(user_info) && LibC.geteuid != 0

      # Effective root can still give every id up. A split-id launch whose
      # effective uid is not 0 has no privilege to drop and cannot be trusted to
      # be the requested user either, so it fails instead of running on.
      unless LibC.geteuid == 0
        # A non-root server can read another user's authorized_keys, so without
        # this check a key holder would get a shell as whoever the server runs
        # as instead of as themselves.
        LibC.write(2, PRIVILEGE_MISMATCH_FAILED.to_unsafe, PRIVILEGE_MISMATCH_FAILED_SIZE)
        LibC._exit(1)
      end

      LibC._exit(1) if LibC.setgid(user_info.gid) < 0
      # The list was resolved in the parent, because initgroups would allocate
      # and call the name service here, in a process forked while helper threads
      # may hold locks in both. Without a list the child gives up.
      if group_list = groups
        LibC._exit(1) if LibC.setgroups(group_list.count, group_list.pointer) < 0
      else
        LibC._exit(1)
      end

      # As root this sets the real, effective and saved uid together, so no
      # privilege survives the call.
      if LibC.setuid(user_info.uid) >= 0 && runs_as?(user_info)
        return
      end

      # The child has no logging left after the fork, so the failure goes
      # straight to stderr: the user would otherwise see a session that exits
      # with no explanation.
      LibC.write(2, PRIVILEGE_DROP_FAILED.to_unsafe, PRIVILEGE_DROP_FAILED_SIZE)
      LibC._exit(1)
    end

    # Whether the process runs as exactly `user_info` with nothing privileged
    # left over. Both id pairs must match: a setuid/setgid launch leaves the
    # effective ids privileged while the real ones name the target.
    private def self.runs_as?(user_info : UserInfo) : Bool
      LibC.getuid == user_info.uid && LibC.geteuid == user_info.uid &&
        LibC.getgid == user_info.gid && LibC.getegid == user_info.gid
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

    # argv[0] that makes a shell a login shell: "-" plus the base name.
    def self.login_argv0(shell : String) : String
      "-#{File.basename(shell)}"
    end

    # The fixed PATH for a session of `uid`.
    def self.session_path(uid : LibC::UidT) : String
      uid == 0 ? SUPERUSER_PATH : DEFAULT_PATH
    end

    # Build the child's environment for execve. Nothing is copied from the
    # server's own environment: PATH and LANG are fixed, the rest comes from the
    # passwd record and the client allowlist.
    # Kept public so ExecSession can reuse it for command mode.
    # The returned Env owns the C strings as well as the pointers into them.
    def self.build_env(user_info : UserInfo, term_type : String = "", extra : Hash(String, String) = {} of String => String) : Env
      base = {
        "TERM"    => client_env_value?("TERM", term_type) ? term_type : FALLBACK_TERM,
        "HOME"    => user_info.home || "/",
        "USER"    => user_info.username,
        "LOGNAME" => user_info.username,
        "SHELL"   => user_info.shell || "/bin/sh",
        "PATH"    => session_path(user_info.uid),
        "LANG"    => DEFAULT_LANG,
      }

      # Only allowlisted settings are taken from the client; none of them names
      # the account or its search path, so those stay as the record has them.
      extra.each do |key, value|
        next unless client_env_key?(key) && client_env_value?(key, value)
        base[key] = value
      end

      Env.new(base.map { |k, v| "#{k}=#{v}" })
    end

    # Whether a client may set this variable at all.
    def self.client_env_key?(key : String) : Bool
      return false unless key.valid_encoding?
      CLIENT_ENV_KEYS.includes?(key) || key.matches?(LOCALE_KEY)
    end

    # Whether `value` is acceptable for the allowlisted variable `key`.
    def self.client_env_value?(key : String, value : String) : Bool
      return false unless value.valid_encoding?
      return value.matches?(CLIENT_ENV_NAME) unless key == "TZ"
      value.matches?(CLIENT_ENV_ZONE) && !value.includes?("..")
    end

    # The supplementary group list a session child installs with setgroups(2).
    # Resolved in the parent because the child may only make raw non-allocating
    # calls, and getgrouplist (like initgroups) allocates: a malloc arena lock
    # held by another scheduler thread at fork time would deadlock the child.
    class GroupList
      # One call hands back a whole user's groups; a broken NSS backend must not
      # make the buffer unbounded, so growth stops at the kernel's own limit
      # (NGROUPS_MAX), above which setgroups(2) would fail anyway.
      INITIAL_GROUPS =     32
      MAX_GROUPS     = 65_536

      getter count : LibC::SizeT
      getter pointer : Pointer(LibC::GidT)

      def initialize(@groups : Array(LibC::GidT))
        @count = LibC::SizeT.new(@groups.size)
        @pointer = @groups.to_unsafe
      end

      def to_a : Array(LibC::GidT)
        @groups.dup
      end

      # What the session may log when it carries on with the local groups.
      FALLBACK_LOG = Server::LogThrottle.new(60.seconds)

      # nil when the list cannot be resolved; the caller then refuses. This is
      # the strict form, which the access policy uses (`AccessPolicy.group_names`):
      # a DenyGroups or AllowGroups entry cannot be checked against a list that
      # is missing, or shorter than the directory's, so it never falls back.
      #
      # getgrouplist can block on the name service, so it runs on a helper
      # thread (`Server::Blocking`) with the same growth rule as before:
      # INITIAL_GROUPS to MAX_GROUPS. A call that times out or cannot be started
      # is nil too, and logged. It never takes a reserved helper (no `local:`):
      # for a local account glibc still asks every configured source, so it can
      # hang for root as well, and the reserved ones are for the calls that
      # cannot. Its key is its own, so a stuck one does not block the account's
      # key file or shadow lookup.
      def self.resolve(user_info : UserInfo, closed : Proc(Bool) = Server::Blocking::NEVER_CLOSED,
                       pool : Server::Blocking::Pool = Server::Blocking.pool,
                       work : LibBlocking::Work = Server::Blocking::GROUPS) : GroupList?
        attempt(user_info, closed, pool, work)[0]
      end

      # The list a session child installs. As `resolve`, except that a local
      # account (its name, uid and gid all match its /etc/passwd entry) whose
      # call could not finish (timed out, found no free helper, was blocked by an
      # earlier stuck one, or could not be started) gets the groups the local
      # /etc/group names: its primary group and every group that lists it as a
      # member. That can only be fewer groups than the directory would add, and
      # it keeps the administrator able to log in while the directory hangs. A
      # call that finished with an error still refuses, and so does a missing or
      # unreadable /etc/group.
      def self.resolve_for_session(user_info : UserInfo, closed : Proc(Bool) = Server::Blocking::NEVER_CLOSED,
                                   pool : Server::Blocking::Pool = Server::Blocking.pool,
                                   work : LibBlocking::Work = Server::Blocking::GROUPS,
                                   accounts : Server::LocalAccounts::Passwd = Server::LocalAccounts.passwd,
                                   groups : Server::LocalAccounts::Groups = Server::LocalAccounts.groups,
                                   log : Server::LogThrottle = FALLBACK_LOG) : GroupList?
        list, stalled = attempt(user_info, closed, pool, work)
        return list if list
        return unless stalled
        return unless accounts.matches?(user_info.username, user_info.uid, user_info.gid)

        ids = groups.groups_for(user_info.username, user_info.gid) || return
        if line = log.line("fallback", "The group list of #{Sanitize.text(user_info.username)} could not be had from the name service; the session gets the groups of the local group file (#{ids.size})", forensic: true)
          Logger.warn(line)
        end
        new(ids.map { |id| LibC::GidT.new!(id) })
      end

      # The list, or nil and whether the call never finished (as opposed to
      # finishing with an error, or the connection going away).
      private def self.attempt(user_info : UserInfo, closed : Proc(Bool), pool : Server::Blocking::Pool,
                               work : LibBlocking::Work) : {GroupList?, Bool}
        outcome = pool.call("groups:#{user_info.uid}", work, user_info.username.to_slice,
          user_info.gid.to_i64, MAX_GROUPS.to_i64, closed)
        begin
          Server::Blocking.require_done(outcome, "group list", user_info.username)
        rescue Server::Blocking::Failure
          return {nil, outcome.result.timed_out? || outcome.result.busy? || outcome.result.key_blocked? || outcome.result.unavailable?}
        end
        return {nil, false} unless outcome.status == 0

        ids = outcome.data.to_unsafe.as(UInt32*)
        {new(Array(LibC::GidT).new(outcome.data.size // 4) { |index| LibC::GidT.new!(ids[index]) }), false}
      end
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
    # getpwnam_r needs a buffer sized for the longest passwd line. 16 KiB is
    # what the libc man pages suggest and far more than any real entry.
    PASSWD_BUFFER_SIZE = 16 * 1024

    getter username : String
    getter uid : LibC::UidT
    getter gid : LibC::GidT
    getter home : String?
    getter shell : String?

    def initialize(@username : String, @uid : LibC::UidT, @gid : LibC::GidT, @home : String?, @shell : String?)
    end

    # Look up a user by username from the system passwd database.
    #
    # The reentrant call is what makes this safe to run from several connection
    # fibers at once: getpwnam answers from one static buffer, so two lookups
    # racing in the same process can return each other's uid, home and shell.
    # The strings are copied out because the buffer they point into is gone when
    # this frame returns.
    #
    # A name service can take as long as it likes, so the call runs on a helper
    # thread (`Server::Blocking`). nil is an unknown user. A lookup that fails or
    # does not finish raises `Server::Blocking::Failure`; `closed` ends the wait
    # early.
    #
    # The account is named by its own record, not by what was asked for. A name
    # service that ignores case or accepts aliases (SSSD, winbind) finds "alice"
    # for "ALICE"; keeping the client's spelling would let it step around a
    # DenyUsers entry and the shadow expiry lookup, which compare exactly.
    def self.lookup(username : String, closed : Proc(Bool) = Server::Blocking::NEVER_CLOSED,
                    pool : Server::Blocking::Pool = Server::Blocking.pool,
                    work : LibBlocking::Work = Server::Blocking::PASSWD,
                    accounts : Server::LocalAccounts::Passwd = Server::LocalAccounts.passwd) : UserInfo?
      # A name in /etc/passwd may use a reserved helper. The claim, and the
      # account its share of the lane is charged to, come from the entry the
      # local file names for this spelling -- its uid, the same subject the
      # account's other lookups are charged to -- not from the spelling the
      # client chose, so one account's keys share the cap of two and a name
      # cannot borrow another's. The record below still comes from getpwnam_r.
      entry = accounts.entry?(username)
      outcome = pool.call("name:#{username}", work, username.to_slice, closed: closed,
        local: !entry.nil?, subject: entry.try &.uid.to_s)
      # Nobody has a name this long.
      return if outcome.result.too_long?
      Server::Blocking.require_done(outcome, "passwd lookup", username)
      return if outcome.status == -1
      unless outcome.status == 0 && outcome.data.size > 8
        raise Server::Blocking::Failure.new("passwd lookup failed (#{outcome.status})")
      end

      numbers = outcome.data.to_unsafe.as(UInt32*)
      fields = String.new(outcome.data[8, outcome.data.size - 8]).split('\0')
      name = fields[0]?.try { |text| text.empty? ? nil : text } || username
      new(name, LibC::UidT.new!(numbers[0]), LibC::GidT.new!(numbers[1]),
        fields[1]?.try { |text| text.empty? ? nil : text }, fields[2]?.try { |text| text.empty? ? nil : text })
    end
  end
end

# What the session children need and Crystal's stdlib does not declare. The
# numbers are from sys/resource.h; RLIMIT_AS is only used on Linux, where the
# value is the same on every architecture (the BSDs and macOS number it
# differently, so the memory limit is left to them).
lib LibC
  # Newer stdlibs declare these too, and a second constant of the same name is
  # a compile error, so each one is only added when the stdlib does not have it.
  {% unless LibC.has_constant?("RLIMIT_CPU") %}
    RLIMIT_CPU = 0
  {% end %}
  {% if flag?(:linux) %}
    {% unless LibC.has_constant?("RLIMIT_AS") %}
      RLIMIT_AS = 9
    {% end %}
    {% unless LibC.has_constant?("RLIMIT_NPROC") %}
      RLIMIT_NPROC = 6
    {% end %}
  {% else %}
    {% unless LibC.has_constant?("RLIMIT_NPROC") %}
      RLIMIT_NPROC = 7
    {% end %}
  {% end %}

  fun setrlimit(resource : Int, rlim : Rlimit*) : Int
  fun setgroups(size : SizeT, grouplist : GidT*) : Int
  fun getgrouplist(user : Char*, group : GidT, groups : GidT*, ngroups : Int32*) : Int
  fun getgid : GidT
  # Crystal's stdlib declares the real ids only; a dropped-privilege check has
  # to look at the effective ones as well.
  fun geteuid : UidT
  fun getegid : GidT
end
