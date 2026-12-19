require "../agesh"
require "socket"

module AgeSh
  module CopyCLI
    # age-cp's own options that take a value.
    VALUE_OPTIONS = {"-l", "--login", "-p", "--port", "-i", "--identity"}

    # How long to wait for the TCP connect, and for one read while the
    # pre-session protocol runs. The read deadline is cleared before the data
    # stream starts, so a slow transfer is never cut off.
    CONNECT_TIMEOUT  = 10.seconds
    PROTOCOL_TIMEOUT = 30.seconds

    # How long the whole pre-session exchange may take. Per-read timeouts alone
    # do not bound it: a peer can send one byte just inside each of them and keep
    # the tunnel open indefinitely, so handshake, authentication and exec setup
    # share one absolute deadline instead.
    HANDSHAKE_TIMEOUT = 60.seconds

    def self.run(args : Array(String)) : Nil
      Dumpable.disable || Logger.warn("could not make the process non-dumpable")
      # Only treat -v/-h as age-cp's own flags when they lead the command line.
      # Mid-command they belong to the wrapped rsync (e.g. -h = human-readable,
      # -v = verbose) and must be forwarded, not intercepted.
      case args[0]?
      when nil
        print_help(STDERR)
        return
      when "-v", "--version"
        puts "age-cp v#{Constants::VERSION}"
        return
      when "-h", "--help"
        print_help(STDOUT)
        return
      end

      # --debug turns on verbose logging. Only an occurrence before an explicit
      # `--` is age-cp's own flag: everything after that `--` belongs to the
      # remote command and is forwarded verbatim. Direct mode re-adds --debug to
      # the --rsh command so the tunnel child (which prints the handshake/auth
      # logs) is verbose too.
      head, remote = split_remote_command(args)
      debug = head.includes?("--debug")
      Logger.level = Logger::DEBUG if debug
      head = head.reject("--debug")

      # Mode detection:
      # 1. Explicit tunnel: flags -- command   (age-cp [flags] host -- rsync ...)
      # 2. rsync's --rsh invocation: flags host rsync --server ... (no --)
      # 3. Direct mode: anything else, and it wraps rsync locally
      begin
        if invocation = tunnel_invocation(head, remote)
          run_tunnel(invocation.flags, invocation.command)
        else
          run_direct(head, debug)
        end
      rescue ex : UsageError
        STDERR.puts "Error: #{ex.message}"
        print_help(STDERR)
        LibC.exit(1)
      end
    end

    # A command line that runs `command` on the far end of the tunnel.
    record TunnelInvocation, flags : Array(String), command : Array(String)

    # Splits the command line at the first bare `--`: the part before it holds
    # age-cp's own arguments and the part after it is the remote command. The
    # second element is nil when there is no `--`.
    def self.split_remote_command(args : Array(String)) : {Array(String), Array(String)?}
      index = args.index("--")
      return {args, nil} unless index
      {args[0...index], args[index + 1..]}
    end

    # Decides tunnel vs direct mode without touching the process state, so the
    # decision can be tested on its own. Returns nil for a direct copy.
    def self.tunnel_invocation(head : Array(String), remote : Array(String)?) : TunnelInvocation?
      return TunnelInvocation.new(head, remote) if remote

      flags, host, command = parse_rsh_args(head)
      return unless rsync_invocation?(host, command)
      TunnelInvocation.new(flags + [host], command)
    end

    # rsync runs its --rsh as `<rsh> <host> <remote-command>...`, and the remote
    # command always starts with the rsync program it wants on the far end. Any
    # other command line with a first operand is a direct copy, which is what
    # keeps a trailing flag or a colon inside a path from misrouting it.
    def self.rsync_invocation?(host : String, command : Array(String)) : Bool
      return false if host.empty?
      program = command.first?
      !program.nil? && File.basename(program) == "rsync"
    end

    # Tunnel mode: connect, auth, exec remote command, proxy stdin/stdout.
    # This is the --rsh replacement mode used by rsync. `command` is the remote
    # argv and is sent as a list, so an argument may hold spaces or quotes.
    private def self.run_tunnel(flags : Array(String), command : Array(String)) : Nil
      if command.empty?
        STDERR.puts "Error: no command given"
        STDERR.puts "Usage: age-cp [options] host -- command [args...]"
        LibC.exit(1)
      end
      host, port, username, identity = parse_tunnel_args(flags)
      strict = strict_host_keys?(flags)
      ident = Client::Identity.load_or_exit(File.expand_path(identity))

      socket : TCPSocket? = nil
      begin
        # Connect
        socket = TCPSocket.new(host, port, connect_timeout: CONNECT_TIMEOUT)
        socket.tcp_nodelay = true
        socket.read_timeout = PROTOCOL_TIMEOUT

        # Phases 1-3 run under one absolute deadline: a peer that dribbles bytes
        # just inside every per-read timeout still cannot hold the tunnel for
        # longer than HANDSHAKE_TIMEOUT, because the watchdog closes the socket.
        transport = Deadline.run(socket, HANDSHAKE_TIMEOUT, "connection setup") do
          # Phase 1: Handshake, with the server's host key pinned in known_hosts.
          # A host key that changed aborts here, before any credentials are sent.
          known_hosts = Client::KnownHosts.new(Client::KnownHosts.default_path)
          session, transcript = Client::Connect.establish(socket, host, port, known_hosts, strict: strict)

          # Phase 2: Authenticate
          Authentication.client(session, socket, transcript, username, ident)

          # Phase 3: Exec setup
          Session.client_exec_setup(session, socket, command)
          session
        end

        # Phase 4: Proxy stdin/stdout (no terminal raw mode)
        socket.read_timeout = nil
        exit_code = tunnel_proxy(transport, socket)

        LibC.exit(exit_code)
      rescue ex : IO::TimeoutError
        STDERR.puts "Error: connection to #{host}:#{port} timed out (#{ex.message})"
        LibC.exit(1)
      rescue ex : AgeSh::Error
        STDERR.puts "Error: #{ex.message}"
        LibC.exit(1)
      rescue ex : Socket::Error
        STDERR.puts "Error: #{ex.message}"
        LibC.exit(1)
      ensure
        socket.try(&.close) rescue nil
      end
    end

    # Direct mode: check rsync, exec rsync with age-cp as --rsh.
    private def self.run_direct(args : Array(String), debug : Bool) : Nil
      options = parse_direct_args(args)
      validate_direct_operands(options.positional)

      source = options.positional[0]
      username, host, remote_path = parse_direct_destination(options.username, options.positional[1])
      rsync_flags = direct_rsync_flags(options.rsync_flags, options.progress?)

      # Check rsync is available locally
      unless ExecSession.command_exists?("rsync")
        STDERR.puts "Error: rsync is not installed. Install it with your package manager."
        LibC.exit(1)
      end

      # Resolve age-cp's own path for the --rsh argument
      age_cp_path = Process.executable_path || "age-cp"

      # Build rsync command. Any pass-through flags (e.g. --progress) go before
      # the --rsh argument and the file operands.
      #
      # --protect-args: the remote command runs without a shell, which is why the
      # remote path reaches rsync as one argument. Without it rsync shell-escapes
      # that path, and the backslashes it adds arrive literally: "/tmp/a b;c"
      # would create or overwrite "/tmp/a\ b\;c" instead of the file asked for.
      rsh_words = [age_cp_path, "-l", username, "-p", options.port.to_s, "-i", options.identity]
      rsh_words << "--debug" if debug
      rsh_words << "--strict-host-keys" if options.strict?
      rsync_argv = ["rsync", "-az", "--protect-args"]
      rsync_argv.concat(rsync_flags)
      rsync_argv << "--rsh=#{rsh_words.map { |word| rsh_quote(word) }.join(' ')}"
      # A user name or a source that starts with "-" must stay an operand.
      rsync_argv << "--"
      rsync_argv << source
      rsync_argv << "#{username}@#{formatted_host(host)}:#{remote_path}"

      # Hand off to rsync
      c_argv = rsync_argv.map(&.to_unsafe)
      c_argv << Pointer(UInt8).null
      LibC.execvp("rsync", c_argv.to_unsafe)
      # If execvp fails
      STDERR.puts "Error: failed to exec rsync"
      LibC.exit(127)
    end

    # Quotes one word of the --rsh value. rsync splits that value into words
    # itself, not with a shell, so a path containing a space has to be quoted or
    # it arrives at rsync as two words. Inside quotes rsync reads a doubled
    # quote as one literal quote and gives backslashes no special meaning.
    def self.rsh_quote(word : String) : String
      "'#{word.gsub('\'', "''")}'"
    end

    # Puts an IPv6 literal back in brackets so it is unambiguous in the
    # "host:path" spec rsync receives.
    private def self.formatted_host(host : String) : String
      host.includes?(':') ? "[#{host}]" : host
    end

    # Arguments for direct mode. Flags age-cp does not recognize are passed
    # straight through to rsync, so e.g. `-P`, `--progress`, or
    # `--bwlimit=1M` work as expected.
    private class DirectOptions
      property username : String
      property port : Int32
      property identity : String
      property? progress : Bool
      property? strict : Bool
      getter positional : Array(String)
      getter rsync_flags : Array(String)

      def initialize(@username, @port, @identity)
        @progress = false
        @strict = false
        @positional = [] of String
        @rsync_flags = [] of String
      end
    end

    # Public so specs can exercise argument parsing without spawning rsync.
    def self.parse_direct_args(args : Array(String)) : DirectOptions
      args = split_long_values(args)
      # Only missed when neither -l nor the destination names a user.
      options = DirectOptions.new(ENV["USER"]? || "", Constants::DEFAULT_PORT,
        File.expand_path(Constants::DEFAULT_IDENTITY_FILE, home: true))

      i = 0
      while i < args.size
        i = consume_direct_arg(args, i, options)
        i += 1
      end
      options
    end

    private def self.consume_direct_arg(args : Array(String), index : Int32, options : DirectOptions) : Int32
      arg = args[index]
      case arg
      when "-l", "--login"
        index += 1
        options.username = Args.require_value(arg, args[index]?)
      when "-p", "--port"
        index += 1
        options.port = Args.require_port(arg, args[index]?)
      when "-i", "--identity"
        index += 1
        options.identity = Args.require_value(arg, args[index]?)
      when "--strict-host-keys"
        options.strict = true
      when "--progress"
        # age-cp convenience: a single overall, human-readable progress bar
        # (expands to rsync's --info=progress2 -h) so you don't have to know
        # rsync's native switches.
        options.progress = true
      else
        if arg.starts_with?('-')
          options.rsync_flags << arg
        else
          options.positional << arg
        end
      end
      index
    end

    # Require exactly one source and one destination. Refusing extra operands
    # catches typos (e.g. a stray valid filename) instead of silently copying
    # something the user didn't intend.
    private def self.validate_direct_operands(positional : Array(String)) : Nil
      if positional.size < 2
        STDERR.puts "Error: source and destination required"
        STDERR.puts "Usage: age-cp [options] source [user@]host:dest"
        LibC.exit(1)
      elsif positional.size > 2
        STDERR.puts "Error: too many arguments (#{positional.size}); expected one source and one destination"
        STDERR.puts "Usage: age-cp [options] source [user@]host:dest"
        LibC.exit(1)
      end
    end

    # A destination split into its parts, before the '~' notes.
    record DirectDestination, username : String, host : String, remote_path : String

    # Splits "[user@]host:path" without exiting, so the rules can be tested:
    # nil when the spec has no host:path split at all. The '~' expansion and the
    # usage error stay in the caller.
    def self.split_direct_destination(username : String, dest_spec : String) : DirectDestination?
      split = Address.split(dest_spec)
      remainder = split.remainder
      return unless remainder
      host = split.host
      return if host.empty?
      DirectDestination.new(split.username || username, host, remainder)
    end

    # Split "[user@]host:path" and expand a leading '~' the way a remote shell
    # would have. There is no remote shell here, but the server chdirs to the
    # user's home before exec, so a relative path lands there.
    private def self.parse_direct_destination(username : String, dest_spec : String) : {String, String, String}
      destination = split_direct_destination(username, dest_spec)
      unless destination
        STDERR.puts "Error: destination must be in [user@]host:path format"
        STDERR.puts "Usage: age-cp [options] source [user@]host:dest"
        LibC.exit(1)
      end
      if destination.username.empty?
        STDERR.puts "Error: cannot determine username (USER not set); specify user@host explicitly"
        LibC.exit(1)
      end
      {destination.username, destination.host, expand_destination_tilde(destination.remote_path)}
    end

    # '~user' can't be resolved without the remote passwd, so warn instead.
    private def self.expand_destination_tilde(remote_path : String) : String
      if remote_path == "~"
        STDERR.puts "Note: '~' isn't expanded by a remote shell; targeting the home directory."
        "."
      elsif remote_path.starts_with?("~/")
        path = remote_path[2..]
        STDERR.puts "Note: '~/' isn't expanded by a remote shell; resolving '#{path}' relative to the home directory."
        path
      elsif remote_path.starts_with?('~')
        STDERR.puts "Warning: '~user' paths aren't expanded (no remote shell); use an absolute path if this fails."
        remote_path
      else
        remote_path
      end
    end

    private def self.direct_rsync_flags(rsync_flags : Array(String), progress : Bool) : Array(String)
      return rsync_flags unless progress
      rsync_flags + ["--info=progress2", "-h"]
    end

    # Proxy stdin/stdout through the encrypted channel.
    # Returns the remote exit code (0 on success), or Pipeline::LOCAL_FAILURE
    # when a local pump failed.
    #
    # One pump sends stdin to the server and then TAG_SESSION_END; the other
    # reads server output until it receives TAG_EXIT_CODE or a clean end of
    # stream. The record pump runs on this fiber, so it can never hang waiting
    # for a code the server didn't send, and a stream that stops mid-record is
    # reported as an error rather than as success. A failure on the local side,
    # reading stdin or writing stdout, is recorded instead of discarded and
    # overrides the remote code: the data it lost is gone even if the server
    # still reported 0.
    private def self.tunnel_proxy(
      transport : Transport::Session,
      socket : TCPSocket,
    ) : Int32
      writer = Client::Writer.new(transport, socket)
      reader = TunnelReader.new(transport, socket)

      # close_on_finalize: false - these wrap the process's own stdio; a
      # finalizer closing them would hand fd 0/1 back to the OS.
      stdin_io = IO::FileDescriptor.new(0, close_on_finalize: false)
      stdout_io = IO::FileDescriptor.new(1, close_on_finalize: false)

      # stdin -> socket. Only a stdin that ended cleanly is announced as the end
      # of the session; a failed read must not pass for end of file, or the
      # remote command would finish as though it had all of the input.
      forward = -> : Nil do
        Pipeline.run(stdin_io, prefix: 1) do |chunk|
          chunk[0] = Constants::TAG_DATA
          writer.send_prefaced(chunk)
        end
        writer.send_session_end
      end

      # socket -> stdout.
      fill = ->(buffer : Bytes) { reader.next_payload(buffer) }
      deliver = -> : Nil do
        Pipeline.run_filled(fill) do |chunk|
          stdout_io.write(chunk)
          stdout_io.flush
        end
      end

      # Closing the socket is what stops the pump that is parked on it.
      cancel = -> : Nil do
        socket.close rescue nil
      end

      failure = Pipeline.run_copy(forward, deliver, cancel)

      if failure
        STDERR.puts "Error: #{failure.message}"
      elsif !reader.exit_code_reported?
        STDERR.puts "Warning: the remote command ended without reporting an exit status"
      end
      Logger.debug("Tunnel proxy ended")
      Pipeline.exit_status(reader.exit_code, failure)
    end

    # Reads the server's records in tunnel mode, handing out one data payload at
    # a time. Control records (stderr, exit code, session end) are dealt with
    # here so they never reach the data stream: stderr goes to our stderr, the
    # exit code is kept for the caller, and either one ends the stream.
    #
    # The stream ends cleanly only at a frame boundary. A partial header, a
    # partial record, a zero length and an oversize length are truncation or
    # corruption and raise Error instead of passing for a clean end.
    class TunnelReader
      # Exit code reported when the server never sends TAG_EXIT_CODE. The server
      # always sends it for a session it started, so reaching the end of the
      # stream without one means it died or gave up: reporting 0 there would
      # report an unfinished transfer as a success.
      NO_EXIT_CODE = 255

      getter exit_code : Int32

      def initialize(@transport : Transport::Session, @io : IO)
        @exit_code = NO_EXIT_CODE
        @done = false
        @ciphertext = Bytes.new(Constants::MAX_RECORD_SIZE)
      end

      # Whether the server told us how the command ended.
      def exit_code_reported? : Bool
        @exit_code != NO_EXIT_CODE
      end

      # Decrypts the next data record into `dst` and returns its payload as a
      # slice of `dst`, or nil once the server is done.
      def next_payload(dst : Bytes) : Bytes?
        return if @done

        loop do
          record = read_record
          break unless record

          tag, payload = @transport.recv_record(record, dst)
          case tag
          when Constants::TAG_DATA
            return payload
          when Constants::TAG_STDERR
            STDERR.write(payload)
            STDERR.flush
          when Constants::TAG_EXIT_CODE
            byte = payload[0]?
            raise Error.new("Exit code record is empty") unless byte
            @exit_code = byte.to_i
            Logger.debug("Remote exit code: #{@exit_code}")
            break
          when Constants::TAG_SESSION_END
            break
          else
            Logger.warn("Unknown data channel tag: #{tag}")
          end
        end

        @done = true
        nil
      end

      # Reads the next wire record into this reader's ciphertext buffer. The
      # first header byte is read on its own so that an empty stream (nil) is
      # distinguishable from a header that stops after one byte.
      private def read_record : Bytes?
        header = @ciphertext[0, Framer::FRAME_HEADER_SIZE]
        first = @io.read_byte
        return if first.nil?
        header[0] = first

        read = 1 + read_into(header[1, Framer::FRAME_HEADER_SIZE - 1])
        if read < Framer::FRAME_HEADER_SIZE
          raise Error.new("Truncated record header: #{read} of #{Framer::FRAME_HEADER_SIZE} bytes")
        end

        length = IO::ByteFormat::BigEndian.decode(UInt32, header)
        raise Error.new("Invalid record length: 0") if length == 0
        if length > Constants::MAX_RECORD_SIZE
          raise Error.new("Invalid record length: #{length} > #{Constants::MAX_RECORD_SIZE}")
        end

        record = @ciphertext[0, length]
        read = read_into(record)
        raise Error.new("Truncated record: #{read} of #{length} bytes") if read < length
        record
      end

      # Fills `buf` and returns how many bytes arrived before the stream ended.
      private def read_into(buf : Bytes) : Int32
        offset = 0
        while offset < buf.size
          count = @io.read(buf[offset, buf.size - offset])
          break if count == 0
          offset += count
        end
        offset
      end
    end

    # Parse tunnel-mode arguments: -l user, -p port, -i identity, host.
    # Public so specs can exercise argument parsing without connecting.
    def self.parse_tunnel_args(args : Array(String)) : {String, Int32, String, String}
      args = split_long_values(args)
      options = TunnelOptions.new(ENV["USER"]? || "", Constants::DEFAULT_PORT,
        File.expand_path(Constants::DEFAULT_IDENTITY_FILE, home: true))

      i = 0
      while i < args.size
        i = consume_tunnel_arg(args, i, options)
        i += 1
      end

      if options.user.empty?
        raise UsageError.new("cannot determine username (USER not set; use -l user)")
      end
      if options.host.empty?
        raise UsageError.new("no host specified (use user@host or -l user host)")
      end

      {options.host, options.port, options.user, options.identity}
    end

    # Writes age-cp's own "--port=22" as "--port 22". Left alone it would be one
    # unknown word, which direct mode hands to rsync, and the copy would go to
    # the default port or use the default identity.
    private def self.split_long_values(args : Array(String)) : Array(String)
      args.flat_map do |arg|
        name, separator, value = arg.partition('=')
        own = !separator.empty? && name.starts_with?("--") && VALUE_OPTIONS.includes?(name)
        own ? [name, value] : [arg]
      end
    end

    # Whether the flags or the environment ask for strict host key checking.
    def self.strict_host_keys?(flags : Array(String)) : Bool
      flags.includes?("--strict-host-keys") || Client::Connect.strict_from_env?
    end

    # Arguments for tunnel mode.
    private class TunnelOptions
      property user : String
      property port : Int32
      property identity : String
      property host : String

      def initialize(@user, @port, @identity)
        @host = ""
      end
    end

    private def self.consume_tunnel_arg(args : Array(String), index : Int32, options : TunnelOptions) : Int32
      arg = args[index]
      case arg
      when "-l", "--login"
        index += 1
        options.user = Args.require_value(arg, args[index]?)
      when "-p", "--port"
        index += 1
        options.port = Args.require_port(arg, args[index]?)
      when "-i", "--identity"
        index += 1
        options.identity = Args.require_value(arg, args[index]?)
      when "--strict-host-keys"
        # Read by `strict_host_keys?`.
      else
        # There is no rsync here to hand an unknown option to. Ignoring one
        # would connect without what it asked for: a misspelt
        # --strict-host-keys would pin an unknown server without a word.
        raise UsageError.new("unknown option: #{arg}") if arg.starts_with?("-")
        set_tunnel_host(arg, options)
      end
      index
    end

    # Records the single host operand of a tunnel command line. It is parsed
    # like every other address here, so `host:port` and a bracketed IPv6 host
    # work the same way as in the other modes, and a second operand is a typo
    # rather than a silent override.
    private def self.set_tunnel_host(arg : String, options : TunnelOptions) : Nil
      unless options.host.empty?
        raise UsageError.new("unexpected argument: #{arg.inspect} (host already given as #{options.host.inspect})")
      end

      split = Address.split(arg)
      if user = split.username
        options.user = user
      end
      options.host = split.host
      return unless remainder = split.remainder

      options.port = Args.parse_port(remainder) ||
                     raise UsageError.new("invalid port in #{arg.inspect} (expected #{Args::MIN_PORT}..#{Args::MAX_PORT})")
    end

    # Parse SSH-style args: [flags] host [command...].
    # Only `VALUE_OPTIONS` (with their values) are consumed as age-cp flags.
    # Parsing STOPS at the first non-flag argument (the host).
    # Everything after the host is the remote command (and may start with '-').
    private def self.parse_rsh_args(args : Array(String)) : {Array(String), String, Array(String)}
      flags = [] of String
      host = ""
      command = [] of String
      i = 0
      while i < args.size
        arg = args[i]
        if host.empty?
          if VALUE_OPTIONS.includes?(arg)
            flags << arg
            i += 1
            flags << args[i] if i < args.size
          elsif arg.starts_with?("-")
            flags << arg
          else
            host = arg
          end
        else
          command << arg
        end
        i += 1
      end
      {flags, host, command}
    end

    private def self.print_help(io : IO) : Nil
      io.puts <<-HELP
        age-cp - AGE-encrypted file copy (rsync over agesh)

        Usage:
          age-cp source user@host:dest          Direct mode (wraps rsync)
          age-cp [options] user@host -- command  Tunnel mode (--rsh for rsync)

        Tunnel mode is used internally by rsync via --rsh.
        Direct mode checks rsync is available on both sides.

        Options:
          -l, --login USER   Remote username (default: $USER)
          -p, --port PORT    Server port (default: #{Constants::DEFAULT_PORT})
          -i, --identity FILE
                             Post-quantum identity file (default: ~/.age/identity)
          --progress         Show a transfer progress bar
          --strict-host-keys Refuse a server whose host key is not pinned yet
                             (also AGESH_STRICT_HOST_KEYS=1)
          --debug            Verbose connection logging
          -v, --version      Show version
          -h, --help         Show this help

        Any other flags are passed straight through to rsync (e.g. -P,
        --bwlimit=1M). Note: -v/-h are age-cp's own only as the first argument;
        elsewhere they go to rsync (verbose / human-readable).

        Remote paths:
          Commands run without a remote shell, so '~' is NOT expanded. Direct
          mode rewrites a leading '~/' to a home-relative path automatically;
          for the --rsh form, use an absolute path or one relative to the home
          directory (e.g. host:dir instead of host:~/dir). Direct mode always
          passes --protect-args (-s) so a space or ';' in a path stays part of
          the path; pass -s too when you drive rsync through an age-cp tunnel.

        Examples:
          age-cp ./src user@host:/tmp/dest
          age-cp ./src user@host:dir          # lands in the home directory

          # Drive rsync yourself (verbose/progress, custom flags):
          rsync -avzs --progress \\
            --rsh="age-cp -l user -p #{Constants::DEFAULT_PORT} -i /path/to/identity" \\
            ./src user@host:dir
        HELP
    end
  end
end
