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
    # `closed` ends the group lookup early and refuses the session before the
    # fork once the connection is gone.
    def self.spawn_with_pipes(
      argv : Array(String),
      user_info : UserInfo,
      env : Hash(String, String) = {} of String => String,
      closed : Proc(Bool) = Server::Blocking::NEVER_CLOSED,
    ) : ExecResult
      raise Error.new("Empty command") if argv.empty?

      # --- PARENT: build all C data before fork ---
      child_env = UserSession.build_env(user_info, "", env)
      envp = child_env.to_unsafe

      # execve cannot search PATH and the child must stay LibC-only, so the
      # paths to try are built here. Nothing is stat'ed: the server may see
      # files the user cannot, so only the child's execve decides.
      program = argv[0]
      candidates = exec_candidates(program, child_env.path)
      exec_paths = candidates.map(&.to_unsafe)
      failure = "agesh: #{Sanitize.text(program)}: command not found or not executable\n"

      # Build null-terminated C argv
      c_argv = argv.map(&.to_unsafe)
      c_argv << Pointer(UInt8).null
      c_argv_ptr = c_argv.to_unsafe

      max_fd = ChildFds.max_open_fds
      home_str = UserSession.required_home(user_info)
      # Supplementary groups are resolved before the fork: the child may only
      # make non-allocating calls.
      groups = UserSession.root_groups(user_info, closed)
      parent_pid = LibC.getpid
      UserSession.check_forking_thread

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

      # A server started with 0-2 closed would have handed the pipes those
      # numbers; the child closes the wrong ends and duplicates the right
      # ones onto 0-2 below, so a pipe sitting on one of those numbers would
      # be dup2'd onto itself (keeping FD_CLOEXEC, closing the stream at
      # execve) or clobbered by an earlier dup2. Move every end out of the
      # low range first (issue #158). The assignments are inlined because a
      # StaticArray passed to a method is a copy: the new numbers would be
      # lost while the old ones were already closed.
      begin
        stdin_fds[0] = ChildFds.relocate_low(stdin_fds[0])
        stdin_fds[1] = ChildFds.relocate_low(stdin_fds[1])
        stdout_fds[0] = ChildFds.relocate_low(stdout_fds[0])
        stdout_fds[1] = ChildFds.relocate_low(stdout_fds[1])
        stderr_fds[0] = ChildFds.relocate_low(stderr_fds[0])
        stderr_fds[1] = ChildFds.relocate_low(stderr_fds[1])
      rescue ex : Error
        close_pipe(stdin_fds)
        close_pipe(stdout_fds)
        close_pipe(stderr_fds)
        raise ex
      end

      # The lookup is behind: a connection that went away while it ran gets no
      # child, which would run with nobody on either end of it.
      if closed.call
        close_pipe(stdin_fds)
        close_pipe(stdout_fds)
        close_pipe(stderr_fds)
        raise Error.new(UserSession::CONNECTION_CLOSED)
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
        UserSession.die_with_parent(parent_pid)
        UserSession.setsid_or_die

        # Wire up pipes: child reads from stdin, writes to stdout/stderr.
        # stderr is kept SEPARATE from stdout — merging them corrupts binary
        # protocol streams like rsync --server (which muxes over stdout).
        LibC.close(stdin_fds[1])  # close write end of stdin pipe
        LibC.close(stdout_fds[0]) # close read end of stdout pipe
        LibC.close(stderr_fds[0]) # close read end of stderr pipe

        UserSession.dup_or_die(stdin_fds[0], 0)
        UserSession.dup_or_die(stdout_fds[1], 1)
        UserSession.dup_or_die(stderr_fds[1], 2)

        ChildFds.close_inherited(max_fd)

        UserSession.drop_privileges(user_info, groups)
        UserSession.die_with_parent(parent_pid)
        # See `UserSession.spawn_with_master`.
        LibC._exit(1) unless Dumpable.disable
        UserSession.apply_rlimits
        # The umask is inherited verbatim from the server, which may be loose:
        # set the same one a shell session gets.
        LibC.umask(0o022)
        # A home directory the child cannot enter is fatal for the same reason as
        # in a shell session: a relative remote path would otherwise resolve
        # against the server's cwd, in the wrong place with the wrong permissions.
        LibC._exit(1) if LibC.chdir(home_str) < 0

        UserSession.reset_signals

        # Returns only on failure, so the next PATH entry is tried. Relative
        # paths start from the home directory entered above.
        index = 0
        while index < exec_paths.size
          LibC.execve(exec_paths.unsafe_fetch(index), c_argv_ptr, envp)
          index += 1
        end
        LibC.write(2, failure.to_unsafe, failure.bytesize)
        LibC._exit(127)
      else
        # === PARENT PROCESS ===
        LibC.close(stdin_fds[0])  # close read end of stdin pipe
        LibC.close(stdout_fds[1]) # close write end of stdout pipe
        LibC.close(stderr_fds[1]) # close write end of stderr pipe

        # Built before the log line: writing it may yield, and the child must
        # not have been reaped when its pidfd is opened.
        result = ExecResult.new(pid, stdin_fds[1], stdout_fds[0], stderr_fds[0])
        # envp, exec_paths and c_argv_ptr hold only raw pointers into
        # child_env, candidates and c_argv, so all three objects are named in
        # the log line to keep them reachable until the fork is done, as
        # `login_name` does in the shell session.
        Logger.debug("Exec spawned: pid=#{pid} #{log_summary(argv)} env=#{child_env.strings.size} paths=#{candidates.size} argv_slots=#{c_argv.size}")
        result
      end
    end

    # What a log line may say about a command: the program and how many
    # arguments it got. The arguments can hold passwords and tokens.
    def self.log_summary(argv : Array(String)) : String
      "cmd=#{Sanitize.text(argv.first? || "")} args=#{Math.max(argv.size - 1, 0)}"
    end

    # Close both ends of a pipe pair. Only the parent's error paths need it: a
    # failed second or third pipe, or a failed fork, would otherwise leak the
    # fds the attempt already created.
    private def self.close_pipe(fds : StaticArray(LibC::Int, 2)) : Nil
      LibC.close(fds[0])
      LibC.close(fds[1])
    end

    # The paths the child passes to execve, in order. A name containing a path
    # separator is used exactly as given. A bare name is joined to each absolute
    # directory of `path` and is never taken from the current directory.
    def self.exec_candidates(program : String, path : String) : Array(String)
      return [program] if program.includes?('/')
      return [] of String if program.empty?

      path.split(':').select(&.starts_with?('/')).map { |dir| File.join(dir, program) }
    end

    # Whether the bare name `command` is in PATH. For the client's own programs
    # only: the server must not look at files on a user's behalf. A file has to
    # exist, be a regular file and carry at least one execute bit.
    def self.command_exists?(command : String, path : String? = nil) : Bool
      exec_candidates(command, path || ENV["PATH"]? || UserSession::DEFAULT_PATH).any? do |candidate|
        info = File.info?(candidate)
        !info.nil? && info.file? && (info.permissions.value & EXECUTE_BITS) != 0
      end
    end
  end
end
