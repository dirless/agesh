require "../agesh"
require "socket"
require "./copy_stream"
require "./copy_progress"
require "./copy_server"
require "./copy_direct"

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

    # Where the copy path prints the output a peer can influence: the "Error:"
    # lines of a failed copy and, in a direct copy, the far end's own stderr.
    # Production leaves it on STDERR; a spec points it at a buffer to read back
    # what a hostile peer could otherwise have printed, as `Logger.io` does.
    class_property error_io : IO = STDERR

    # Test seam: a connection setup that fails after the handshake hands the
    # transport it was building here, once its keys are wiped, so a spec can
    # verify the keys are gone. Production leaves it nil and the transport is
    # wiped whether or not it is set; a spec points it at a capture, the way
    # `Logger.io` and `error_io` are redirected for specs.
    class_property failed_setup_transport : (Transport::Session? -> Nil)? = nil

    # Peer text in a printed line is clipped at this many characters, so a
    # hostile name cannot make age-cp print an unbounded line. It is generous
    # enough that an honest diagnostic — one quoting a path of the full length
    # the protocol allows — is not cut.
    PEER_TEXT_LIMIT = 4096

    # Prints one "Error:" line. `message` can hold peer-supplied text — a name
    # from the far end's list, an error the core raised over one — so it goes
    # through `Sanitize.text` first: control characters become `?` and the line
    # is clipped, so a name cannot move a cursor, spoof a colour, write a
    # clipboard or forge a log line. Error lines are single-line reports, so
    # newlines are folded like any other control character.
    def self.report_error(message : String) : Nil
      error_io.puts "Error: #{Sanitize.text(message, PEER_TEXT_LIMIT)}"
    end

    # One TAG_STDERR record of a direct copy, as it is printed. The far end's
    # stderr is diagnostic, line-oriented output, so the line breaks are kept
    # and each line is sanitized on its own: control characters — the escape
    # sequences that move a cursor or start an OSC — become `?`, while the text
    # stays readable across lines. A tab is kept, as `Sanitize` keeps it. Tunnel
    # mode does not come through here: the remote command's own stderr is
    # proxied as it is, the way a shell session carries its output.
    def self.sanitize_stderr(payload : Bytes) : String
      String.new(payload).split('\n')
        .map { |line| Sanitize.text(line, PEER_TEXT_LIMIT) }
        .join('\n')
    end

    def self.run(args : Array(String)) : Nil
      Dumpable.disable || Logger.warn("could not make the process non-dumpable")
      # The far end of a direct copy. Checked before anything else, so no other
      # form of the command line can start with this word.
      CopyServer.serve(args[1..]) if server_mode?(args)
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
          run_tunnel(invocation.flags, invocation.command, invocation.auto)
        else
          run_direct(head)
        end
      rescue ex : UsageError
        report_error(ex.message || "")
        print_help(STDERR)
        LibC.exit(1)
      end
    end

    # A command line that runs `command` on the far end of the tunnel.
    # `auto` is true when rsync chose the tunnel itself through --rsh, so the
    # far end's stderr carries peer-influenced diagnostics and gets sanitized;
    # an explicit `age-cp host -- command` stays a raw pass-through.
    record TunnelInvocation, flags : Array(String), command : Array(String), auto : Bool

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
      return TunnelInvocation.new(head, remote, false) if remote

      flags, host, command = parse_rsh_args(head)
      return unless rsync_invocation?(host, command)
      TunnelInvocation.new(flags + [host], command, true)
    end

    # rsync runs its --rsh as `<rsh> <host> <remote-command>...`, and the remote
    # command is always the rsync program it wants on the far end followed by
    # `--server`. Any other command line with a first operand is a direct copy,
    # which is what keeps a trailing flag or a colon inside a path — or a local
    # path named rsync — from misrouting it.
    def self.rsync_invocation?(host : String, command : Array(String)) : Bool
      return false if host.empty?
      program = command.first?
      return false if program.nil? || File.basename(program) != "rsync"
      command[1]? == "--server"
    end

    # Tunnel mode: connect, auth, exec remote command, proxy stdin/stdout.
    # This is the --rsh replacement mode used by rsync. `command` is the remote
    # argv and is sent as a list, so an argument may hold spaces or quotes.
    # `auto` marks the tunnel rsync chose through --rsh: its far end's stderr
    # quotes peer-influenced names, so it goes through `Sanitize` before the
    # terminal. The explicit `age-cp host -- command` form keeps a raw
    # pass-through, the way a shell session carries its output.
    private def self.run_tunnel(flags : Array(String), command : Array(String), auto : Bool = false) : Nil
      if command.empty?
        STDERR.puts "Error: no command given"
        STDERR.puts "Usage: age-cp [options] host -- command [args...]"
        LibC.exit(1)
      end
      host, port, username, identity = parse_tunnel_args(flags)
      strict = strict_host_keys?(flags)
      ident = Client::Identity.load_or_exit(File.expand_path(identity))

      socket : TCPSocket? = nil
      transport : Transport::Session? = nil
      begin
        socket, transport = open_tunnel(host, port, username, ident, strict, command)

        # Phase 4: Proxy stdin/stdout (no terminal raw mode)
        exit_code = tunnel_proxy(transport, socket, auto)

        LibC.exit(exit_code)
      rescue ex : IO::TimeoutError
        report_error("connection to #{host}:#{port} timed out (#{ex.message})")
        LibC.exit(1)
      rescue ex : AgeSh::Error
        report_error(ex.message || "")
        LibC.exit(1)
      rescue ex : Socket::Error
        report_error(ex.message || "")
        LibC.exit(1)
      ensure
        socket.try(&.close) rescue nil
        # The transport keys live only for the transfer; zeroize them before
        # the process exits so a core dump cannot carry them.
        transport.try(&.wipe) rescue nil
        ident.wipe
      end
    end

    # Connects, runs the handshake and authentication, and starts `command` on
    # the far end. Returns the socket and the transport the data stream runs
    # over, with the socket's read deadline cleared. Shared by tunnel mode and
    # direct mode, so both have the same host key pinning, strictness, TCP
    # keepalive and the same absolute deadline on the pre-session exchange. The
    # socket is closed when this raises.
    def self.open_tunnel(host : String, port : Int32, username : String,
                         ident : Client::Identity, strict : Bool,
                         command : Array(String)) : {TCPSocket, Transport::Session}
      socket = TCPSocket.new(host, port, connect_timeout: CONNECT_TIMEOUT)
      transport : Transport::Session? = nil
      begin
        socket.tcp_nodelay = true
        # Dead-peer detection from here on: a copy can idle while the peer
        # works, and a black-holed route would otherwise hold it until TCP
        # retransmission gives up, tens of minutes later.
        Client::Keepalive.apply(socket)
        socket.read_timeout = PROTOCOL_TIMEOUT

        # Phases 1-3 run under one absolute deadline: a peer that dribbles bytes
        # just inside every per-read timeout still cannot hold the tunnel for
        # longer than HANDSHAKE_TIMEOUT, because the watchdog closes the socket.
        transport = Deadline.run(socket, HANDSHAKE_TIMEOUT, "connection setup") do
          # Phase 1: Handshake, with the server's host key pinned in known_hosts.
          # A host key that changed aborts here, before any credentials are sent.
          known_hosts = Client::KnownHosts.new(Client::KnownHosts.default_path)
          session, transcript = Client::Connect.establish(socket, host, port, known_hosts, strict: strict)
          transport = session

          # Phase 2: Authenticate. Authentication wipes the identity's private
          # key once the challenge has been opened.
          Authentication.client(session, socket, transcript, username, ident)

          # Phase 3: Exec setup
          Session.client_exec_setup(session, socket, command)
          session
        end

        socket.read_timeout = nil
        {socket, transport.as(Transport::Session)}
      rescue ex
        # The socket may be dead by now, but a failed setup can leave a live
        # transport behind: zeroize its keys before the caller gives up on it.
        transport.try(&.wipe) rescue nil
        socket.close rescue nil
        failed_setup_transport.try(&.call(transport))
        raise ex
      end
    end

    # Direct mode: a copy in either direction, run by the rsync core in this
    # process (see copy_direct.cr). Refused operands and options exit through
    # the usage error in `run`.
    private def self.run_direct(args : Array(String)) : Nil
      options = parse_direct_args(args)
      plan = direct_plan(options)
      status = run_direct_copy(options, plan)
      STDOUT.flush
      LibC.exit(status)
    end

    # Quotes one word of an --rsh value, for an rsync command line that a user
    # writes. rsync splits that value into words itself, not with a shell, so a
    # path containing a space has to be quoted or it arrives as two words. Inside
    # quotes rsync reads a doubled quote as one literal quote and gives
    # backslashes no special meaning.
    def self.rsh_quote(word : String) : String
      "'#{word.gsub('\'', "''")}'"
    end

    # A destination split into its parts, before the '~' notes.
    record DirectDestination, username : String, host : String, remote_path : String

    # Splits "[user@]host:path" without exiting, so the rules can be tested:
    # nil when the spec has no host:path split at all. The '~' expansion and the
    # usage error stay in the caller. A colon after a slash is part of a local
    # path ("/tmp/a:b" is local), as rsync reads it.
    def self.split_direct_destination(username : String, dest_spec : String) : DirectDestination?
      colon = dest_spec.index(':')
      return if colon && dest_spec[0...colon].includes?('/')

      split = Address.split(dest_spec)
      remainder = split.remainder
      return unless remainder
      host = split.host
      return if host.empty?
      DirectDestination.new(split.username || username, host, remainder)
    end

    # '~user' can't be resolved without the remote passwd, so warn instead. The
    # same rule applies to a destination and to a pulled source: the server
    # chdirs to the user's home before it runs, so a relative path lands there.
    def self.expand_destination_tilde(remote_path : String) : String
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
      auto : Bool = false,
      rekey_policy : Rekey::Policy = Rekey::Policy.new,
    ) : Int32
      writer = Client::Writer.new(transport, socket)

      # Fresh key material from time to time, written through the writer's lock.
      # A failure that is not the socket closing means the keys may be out of
      # step: it ends the copy like a failed pump does.
      rekey_failure = Client::Failure.new
      rekey = Rekey::Client.new(transport, writer, ->(ex : Exception) do
        if ex.is_a?(IO::Error)
          Logger.debug("Rekey stopped: #{ex.message}")
        else
          rekey_failure.record(ex)
          socket.close rescue nil
        end
      end, rekey_policy)
      stop_rekey = Channel(Nil).new
      rekey.start(stop_rekey)
      reader = TunnelReader.new(transport, socket, rekey, stderr: error_io, escape_stderr: auto)

      # close_on_finalize: false - these wrap the process's own stdio; a
      # finalizer closing them would hand fd 0/1 back to the OS.
      stdin_io = IO::FileDescriptor.new(0, close_on_finalize: false)
      stdout_io = IO::FileDescriptor.new(1, close_on_finalize: false)

      # The latch the forward pump checks to tell the session's stop from a
      # real failure; `cancel` sets it before it closes the pumps' IO.
      pump_stop = PumpStop.new

      # stdin -> socket. Only a stdin that ended cleanly is announced as the end
      # of the session; a failed read must not pass for end of file, or the
      # remote command would finish as though it had all of the input.
      forward = -> : Nil do
        begin
          Pipeline.run(stdin_io, prefix: 1) do |chunk|
            chunk[0] = Constants::TAG_DATA
            writer.send_bulk(chunk)
          end
        rescue ex
          # The session's end stops this pump by closing its input; the IO::Error
          # that stop raises is the stop, not a copy failure. Every other failure
          # is reported: input or output that could not be carried is lost even if
          # the remote reported 0.
          raise ex unless pump_stop.stopped? && ex.is_a?(IO::Error)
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

      # Stopping the pumps is what frees one that is parked on its IO: the
      # socket for the delivery pump, and the local input for the forward pump,
      # which would otherwise sit on input the peer will never read once the
      # remote's stream has ended. Closing an fd no pump is on is harmless: the
      # process exits as soon as the proxy returns.
      cancel = -> : Nil do
        pump_stop.stop
        socket.close rescue nil
        stdin_io.close rescue nil
      end

      failure = Pipeline.run_copy(forward, deliver, cancel)
      stop_rekey.close
      rekey.wipe
      reader.wipe
      failure ||= rekey_failure.get

      if failure
        report_error(failure.message || "")
      elsif !reader.exit_code_reported?
        STDERR.puts "Warning: the remote command ended without reporting an exit status"
      end
      Logger.debug("Tunnel proxy ended")
      Pipeline.exit_status(reader.exit_code || TunnelReader::NO_EXIT_CODE, failure)
    end

    # The tunnel's end-of-session latch, checked by the forward pump. `cancel`
    # sets it before it closes the pumps' IO, so a pump stopped that way —
    # which fails on its closed input with an IO::Error — is recognised as
    # stopped rather than reported as a copy failure. Guarded because the
    # setter and the checker run on different fibers, which under `--threads`
    # can run on different threads.
    private class PumpStop
      @mutex = Mutex.new
      @stopped = false

      def stop : Nil
        @mutex.synchronize { @stopped = true }
      end

      def stopped? : Bool
        @mutex.synchronize { @stopped }
      end
    end

    # Reads the server's records in tunnel mode, handing out one data payload at
    # a time. Control records (stderr, exit code, session end) are dealt with
    # here so they never reach the data stream: stderr goes to our stderr, the
    # exit code is kept for the caller, and either one ends the stream. Chaff is
    # a sign of life and is skipped.
    #
    # `RecordReader` does the framing and unwraps padded records. The stream ends
    # cleanly only at a frame boundary: a partial header, a partial record, a
    # zero length and an oversize length are truncation or corruption and raise
    # Error instead of passing for a clean end.
    class TunnelReader
      # The status a copy ends with when the server never sent TAG_EXIT_CODE.
      # The server always sends one for a session it started, so reaching the
      # end of the stream without one means it died or gave up: reporting 0
      # there would report an unfinished transfer as a success. The reported
      # status is kept as nil until it arrives, so a remote command that
      # legitimately exits 255 is never mistaken for this fallback (#168).
      NO_EXIT_CODE = 255

      # An authenticated server can send unknown tags at line rate, so the
      # warning is rate-limited like the server's own: one line a minute.
      UNKNOWN_TAG_LOG = Server::LogThrottle.new(60.seconds)

      # The status the server reported, or nil until it does. `NO_EXIT_CODE`
      # is the caller's fallback, not a value this reader ever reports as
      # though the server had sent it.
      getter exit_code : Int32?

      # `stderr` is where a TAG_STDERR record is printed. `escape_stderr`
      # marks a copy whose far end's stderr carries peer text — a direct copy,
      # or an --rsh tunnel where the remote `rsync --server` quotes remote file
      # names in its diagnostics — so `CopyCLI.sanitize_stderr` goes between the
      # wire and the terminal. The explicit `age-cp host -- command` form leaves
      # the remote command's stderr as it is.
      def initialize(transport : Transport::Session, io : IO, rekey : Rekey::Handler? = nil,
                     *, stderr : IO = STDERR, escape_stderr : Bool = false)
        @reader = RecordReader.new(transport, io, rekey)
        @stderr = stderr
        @escape_stderr = escape_stderr
        @exit_code = nil
        @done = false
      end

      # Whether the server told us how the command ended.
      def exit_code_reported? : Bool
        !@exit_code.nil?
      end

      # Overwrites the reader's ciphertext buffer. Call once the stream's
      # lifetime ends; the payloads handed out are slices of the caller's own
      # buffers, which the caller zeroizes itself.
      def wipe : Nil
        @reader.wipe
      end

      # Decrypts the next data record into `dst` and returns its payload as a
      # slice of `dst`, or nil once the server is done.
      def next_payload(dst : Bytes) : Bytes?
        return if @done

        while record = @reader.next(dst)
          tag, payload = record
          case tag
          when Constants::TAG_DATA
            return payload
          when Constants::TAG_STDERR
            if @escape_stderr
              @stderr.print CopyCLI.sanitize_stderr(payload)
            else
              @stderr.write(payload)
            end
            @stderr.flush
          when Constants::TAG_CHAFF
            # Cover traffic: nothing to show.
          when Constants::TAG_EXIT_CODE
            byte = payload[0]?
            raise Error.new("Exit code record is empty") unless byte
            @exit_code = byte.to_i
            Logger.debug("Remote exit code: #{@exit_code}")
            break
          when Constants::TAG_SESSION_END
            break
          else
            Server::DataTags.warn_unknown(tag, UNKNOWN_TAG_LOG)
          end
        end

        @done = true
        nil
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

    # Writes an option's "--port=22" as "--port 22", for the options in `names`.
    # Left alone it would be one word that the parser does not know, and the
    # copy would go to the default port or use the default identity.
    private def self.split_long_values(args : Array(String), names : Enumerable(String) = VALUE_OPTIONS) : Array(String)
      args.flat_map do |arg|
        name, separator, value = arg.partition('=')
        own = !separator.empty? && name.starts_with?("--") && names.includes?(name)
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
    # The options that take a value (`DIRECT_VALUE_OPTIONS`, which covers
    # `VALUE_OPTIONS`) are consumed with their value, so a value is not taken
    # for the host. Parsing STOPS at the first non-flag argument (the host).
    # Everything after the host is the remote command (and may start with '-').
    private def self.parse_rsh_args(args : Array(String)) : {Array(String), String, Array(String)}
      flags = [] of String
      host = ""
      command = [] of String
      i = 0
      while i < args.size
        arg = args[i]
        if host.empty?
          if DIRECT_VALUE_OPTIONS.includes?(arg)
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
        age-cp - AGE-encrypted file copy (the rsync protocol over agesh)

        Usage:
          age-cp [options] source [user@]host:dest   Push a local source
          age-cp [options] [user@]host:source dest   Pull a remote source
          age-cp [options] user@host -- command      Tunnel: run command on the far end

        Direct copies run the rsync core in this process, so neither end needs
        rsync. The far end runs `age-cp --rsync-server`. A host that has only the
        stock rsync can be used with --rsync-path=rsync.

        Connection options:
          -l, --login USER   Remote username (default: $USER)
          -p, --port PORT    Server port (default: #{Constants::DEFAULT_PORT})
          -i, --identity FILE
                             Post-quantum identity file (default: ~/.age/identity)
          --strict-host-keys Refuse a server whose host key is not pinned yet
                             (also AGESH_STRICT_HOST_KEYS=1)
          --rsync-path=PROGRAM
                             Run PROGRAM --server on the far end instead of
                             age-cp (for example --rsync-path=rsync)
          --debug            Verbose connection logging
          -v, --version      Show version
          -h, --help         Show this help

        Direct copies use -az by default; --no-OPTION takes a part away, e.g.
        --no-compress or --no-owner. Device nodes and fifos are copied only
        with -D, unlike stock rsync's -a.

        Transfer options (as in rsync; -l, -p and -i are age-cp's own):
          -a, --archive      -rlptgo: recursive, links, perms, times, group,
                             owner
          -r, --recursive    --links, --perms, -t/--times, -g/--group and
          -o/--owner         --owner, one by one
          -D                 --devices and --specials (opt-in)
          -z, --compress     -c, --checksum     -u, --update
          -n, --dry-run      --delete           --bwlimit=RATE (KiB/s)
          -P                 --partial and --progress
          --partial          --progress         -h, --human-readable
          -v, --verbose      list the names transferred (repeat for more)
          --exclude=PATTERN  --include=PATTERN  --safe-links

        Any other option is refused by name rather than ignored.

        Remote paths:
          No shell runs on the far end, so '~' is not expanded there. A leading
          '~/' is resolved relative to the home directory; '~user' is not.

        Examples:
          age-cp ./src user@host:/tmp/dest
          age-cp -P user@host:/var/log/app.log ./logs/
          age-cp --progress ./big.iso user@host:dir
          age-cp --rsync-path=rsync ./src user@host:dir   # a host with stock rsync

        Tunnel mode, for stock rsync (which needs rsync on the far end). No shell
        runs there, so pass -s to keep a space or ';' in a path part of the path:
          rsync -avzs --rsh="age-cp -l user -p #{Constants::DEFAULT_PORT} -i /path/to/identity" \\
            ./src user@host:dir
        HELP
    end
  end
end
