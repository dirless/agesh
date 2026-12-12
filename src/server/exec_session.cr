module AgeSh
  # Fork, set user credentials, and exec a command with piped stdin/stdout.
  # No PTY, used for command mode (rsync, etc.).
  # The child process must call execve immediately: no Crystal runtime after fork.
  module ExecSession
    # The execute bits of a file mode (owner, group, other).
    EXECUTE_BITS = 0o111

    # Result of spawning a command with pipes.
    struct ExecResult
      getter child_pid : Int32
      getter stdin_fd : Int32  # write end — write data here to send to child's stdin
      getter stdout_fd : Int32 # read end — read from here to get child's stdout
      getter stderr_fd : Int32 # read end — read from here to get child's stderr
      # For signalling what the child started; the owner closes it.
      getter group : Server::ProcessGroup

      def initialize(@child_pid : Int32, @stdin_fd : Int32, @stdout_fd : Int32, @stderr_fd : Int32)
        @group = Server::ProcessGroup.new(@child_pid)
      end
    end

    # Spawn a command with piped stdin/stdout. `argv` is passed to execve as
    # given: one element is one argument, whatever bytes it holds.
    # All Crystal heap allocations happen in the parent before fork.
    # Returns ExecResult with pipe fds and child pid.
    def self.spawn_with_pipes(
      argv : Array(String),
      user_info : UserInfo,
      env : Hash(String, String) = {} of String => String,
    ) : ExecResult
      raise Error.new("Empty command") if argv.empty?

      # --- PARENT: build all C data before fork ---
      child_env = UserSession.build_env(user_info, "", env)
      envp = child_env.to_unsafe

      # execve cannot search PATH and the child must stay LibC-only, so the
      # program is resolved here against the environment the child will get.
      program = argv[0]
      exec_path = resolve_path(program, child_env.path)
      raise Error.new("#{program}: command not found") unless exec_path

      # Build null-terminated C argv
      c_argv = argv.map(&.to_unsafe)
      c_argv << Pointer(UInt8).null
      c_argv_ptr = c_argv.to_unsafe

      max_fd = ChildFds.max_open_fds
      home_str = UserSession.required_home(user_info)
      # Supplementary groups are resolved before the fork: the child may only
      # make non-allocating calls.
      groups = UserSession.root_groups(user_info)
      parent_pid = LibC.getpid

      # Create pipe pairs
      stdin_fds = uninitialized LibC::Int[2]
      stdout_fds = uninitialized LibC::Int[2]
      stderr_fds = uninitialized LibC::Int[2]
      raise Error.new("pipe(stdin) failed: #{Errno.value}") if LibC.pipe2(stdin_fds, LibC::O_CLOEXEC) < 0
      unless LibC.pipe2(stdout_fds, LibC::O_CLOEXEC) >= 0
        close_pipe(stdin_fds)
        raise Error.new("pipe(stdout) failed: #{Errno.value}")
      end
      unless LibC.pipe2(stderr_fds, LibC::O_CLOEXEC) >= 0
        close_pipe(stdin_fds)
        close_pipe(stdout_fds)
        raise Error.new("pipe(stderr) failed: #{Errno.value}")
      end

      pid = LibC.fork
      if pid < 0
        close_pipe(stdin_fds)
        close_pipe(stdout_fds)
        close_pipe(stderr_fds)
        raise Error.new("fork failed: #{Errno.value}")
      end

      if pid == 0
        # === CHILD PROCESS — no Crystal GC calls past this point ===
        {% if flag?(:linux) %}
          # Die with the parent if it crashes, and be early about it: a parent
          # that died before the call leaves this process orphaned, and the
          # getppid re-check is the only way to notice.
          LibC.prctl(LibC::PR_SET_PDEATHSIG, 9_u64)
          LibC._exit(1) if LibC.getppid != parent_pid
        {% end %}
        LibC.setsid

        # Wire up pipes: child reads from stdin, writes to stdout/stderr.
        # stderr is kept SEPARATE from stdout — merging them corrupts binary
        # protocol streams like rsync --server (which muxes over stdout).
        LibC.close(stdin_fds[1])  # close write end of stdin pipe
        LibC.close(stdout_fds[0]) # close read end of stdout pipe
        LibC.close(stderr_fds[0]) # close read end of stderr pipe

        LibC.dup2(stdin_fds[0], 0)
        LibC.dup2(stdout_fds[1], 1)
        LibC.dup2(stderr_fds[1], 2)

        ChildFds.close_inherited(max_fd)

        UserSession.drop_privileges(user_info, groups)
        UserSession.apply_rlimits
        # The umask is inherited verbatim from the server, which may be loose:
        # set the same one a shell session gets.
        LibC.umask(0o022)
        # A home directory the child cannot enter is fatal for the same reason as
        # in a shell session: a relative remote path would otherwise resolve
        # against the server's cwd, in the wrong place with the wrong permissions.
        LibC._exit(1) if LibC.chdir(home_str) < 0

        # Crystal's runtime ignores SIGPIPE and an ignored disposition survives
        # execve, which turns `cmd | head` into EPIPE noise instead of a dead writer.
        LibC.signal(LibC::SIGPIPE, LibC::SIG_DFL)

        LibC.execve(exec_path, c_argv_ptr, envp)
        LibC._exit(127)
      else
        # === PARENT PROCESS ===
        LibC.close(stdin_fds[0])  # close read end of stdin pipe
        LibC.close(stdout_fds[1]) # close write end of stdout pipe
        LibC.close(stderr_fds[1]) # close write end of stderr pipe

        # Built before the log line: writing it may yield, and the child must
        # not have been reaped when its pidfd is opened.
        result = ExecResult.new(pid, stdin_fds[1], stdout_fds[0], stderr_fds[0])
        Logger.debug("Exec spawned: pid=#{pid} cmd=#{Sanitize.text(argv.join(' '))}")
        result
      end
    end

    # Close both ends of a pipe pair. Only the parent's error paths need it: a
    # failed second or third pipe, or a failed fork, would otherwise leak the
    # fds the attempt already created.
    private def self.close_pipe(fds : StaticArray(LibC::Int, 2)) : Nil
      LibC.close(fds[0])
      LibC.close(fds[1])
    end

    # Resolve a program name to an absolute path execve can use.
    #
    # A name containing a path separator is taken as a path and made absolute
    # here: the child chdirs to the user's home before execve, so a path that
    # only resolves in the server's cwd would exec a different file than the one
    # that was checked. A bare name is looked up in each absolute directory of
    # `path` and is never taken from the server's cwd. Returns nil when nothing
    # is executable, so the caller reports one clear error instead of spawning a
    # child that can only fail.
    def self.resolve_path(program : String, path : String) : String?
      if program.includes?('/')
        return unless executable_file?(program)
        return File.expand_path(program)
      end

      path.split(':').each do |dir|
        next unless dir.starts_with?('/')
        candidate = File.join(dir, program)
        return candidate if executable_file?(candidate)
      end
      nil
    end

    # Whether `command` names something the child could exec. The pre-check and
    # the spawn must agree, so this is the same lookup `resolve_path` does: a
    # name with a separator is taken as a path, a bare name is searched in the
    # PATH the child will get.
    def self.command_exists?(command : String, path : String? = nil) : Bool
      !resolve_path(command, path || ENV["PATH"]? || UserSession::DEFAULT_PATH).nil?
    end

    # Check whether a command can run. The test is metadata based instead of
    # `access(X_OK)` because it runs as the server, which is often root but may
    # not be the user the command runs as: a program that is executable only for
    # that user must not be rejected. A file has to exist, be a regular file and
    # carry at least one execute bit.
    private def self.executable_file?(path : String) : Bool
      info = File.info?(path)
      return false unless info
      return false unless info.file?
      (info.permissions.value & EXECUTE_BITS) != 0
    end
  end
end
