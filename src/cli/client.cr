require "../agesh"
require "socket"

module AgeSh
  module ClientCLI
    # How long to wait for the TCP connect. Without it a peer that never
    # answers is waited on until the kernel gives up, minutes later.
    CONNECT_TIMEOUT = 10.seconds

    # How long one read may take while the pre-session protocol runs. Cleared
    # before the data channel starts: an interactive session is idle whenever
    # the user is, and must never be killed for it.
    PROTOCOL_TIMEOUT = 30.seconds

    # How long the whole pre-session exchange may take. Per-read timeouts alone
    # do not bound it: a peer can send one byte just inside each of them and keep
    # the handshake open indefinitely, so handshake, authentication and session
    # setup share one absolute deadline instead.
    HANDSHAKE_TIMEOUT = 60.seconds

    def self.run(args : Array(String)) : Nil
      Dumpable.disable || Logger.warn("could not make the process non-dumpable")
      # Only a leading flag belongs to this program: later ones are operands.
      case args[0]?
      when nil
        puts "agesh v#{Constants::VERSION}"
        print_help(STDOUT)
        return
      when "-v", "--version"
        puts "agesh v#{Constants::VERSION}"
        return
      when "-h", "--help"
        print_help(STDOUT)
        return
      end

      if args[0] == "keygen"
        run_keygen(args[1..])
        return
      end

      config = begin
        Client::ArgParser.parse(args)
      rescue ex : UsageError
        STDERR.puts "Error: #{ex.message}"
        print_help(STDERR)
        LibC.exit(1)
      end

      identity = Client::Identity.load_or_exit(File.expand_path(config.identity_file))
      run_session(config, identity)
    end

    # Connects, authenticates and proxies the session. Every failure path
    # prints peer-safe text and exits; nothing here returns normally.
    private def self.run_session(config : Client::Config, identity : Client::Identity) : Nil
      socket : TCPSocket? = nil
      transport : Transport::Session? = nil
      begin
        socket = TCPSocket.new(config.host, config.port, connect_timeout: CONNECT_TIMEOUT)
        socket.tcp_nodelay = true
        # Dead-peer detection from here on: a silently partitioned peer would
        # otherwise keep the tty raw and swallow keystrokes into a dead socket.
        Client::Keepalive.apply(socket)
        socket.read_timeout = PROTOCOL_TIMEOUT

        # Phases 1-3 run under one absolute deadline: a peer that dribbles bytes
        # just inside every per-read timeout still cannot hold the client for
        # longer than HANDSHAKE_TIMEOUT, because the watchdog closes the socket.
        transport, term_type, rows, cols = Deadline.run(socket, HANDSHAKE_TIMEOUT) do
          # Phase 1: Handshake, with the server's host key pinned in known_hosts.
          # A host key that changed aborts here, before any credentials are sent.
          known_hosts = Client::KnownHosts.new(File.expand_path(config.known_hosts_file, home: true))
          session, transcript = Client::Connect.establish(socket, config.host, config.port, known_hosts, strict: config.strict_host_keys?)
          transport = session

          # Phase 2: Authenticate. Authentication wipes the identity's private
          # key once the challenge has been opened.
          Authentication.client(session, socket, transcript, config.username, identity)

          # Phase 3: Session setup
          AgeSh::Client::Terminal.update_winsize
          terminal_rows, terminal_cols = AgeSh::Client::Terminal.winsize
          terminal_type = AgeSh::Client::Terminal.term_type
          Session.client_setup(session, socket, terminal_type, terminal_rows, terminal_cols)
          {session, terminal_type, terminal_rows, terminal_cols}
        end

        Logger.debug("Session established: term=#{term_type} #{rows}x#{cols}")

        # Phase 4: Data channel proxy — put terminal in raw mode for the session
        socket.read_timeout = nil
        # close_on_finalize: false - these wrap the process's own stdio, whose
        # fds the runtime closed nothing of; letting a finalizer close them
        # would hand fd 0/1 back to the OS while the process still uses them.
        stdin_io = IO::FileDescriptor.new(0, close_on_finalize: false)
        stdout_io = IO::FileDescriptor.new(1, close_on_finalize: false)
        result = AgeSh::Client::Terminal.raw do
          Client::SessionProxy.run(transport, socket, stdin_io, stdout_io)
        end
        socket.close rescue nil
        exit_with(result)
      rescue ex : IO::TimeoutError
        STDERR.puts "Error: connection to #{Sanitize.text(config.host)}:#{config.port} timed out (#{Sanitize.text(ex.message || "")})"
        LibC.exit(1)
      rescue ex : AgeSh::Error
        STDERR.puts "Error: #{Sanitize.text(ex.message || "")}"
        LibC.exit(1)
      rescue ex : Socket::Error
        STDERR.puts "Error: #{Sanitize.text(ex.message || "")}"
        LibC.exit(1)
      ensure
        socket.try(&.close) rescue nil
        # The transport keys live only for the session's length; zeroize them
        # before the process exits so a core dump cannot carry them.
        transport.try(&.wipe) rescue nil
        identity.wipe
      end
    end

    # Ends with the shell's status, called once the terminal is restored —
    # unless the proxy recorded a local error, which wins over it the way
    # Pipeline.exit_status does for the copy path. Without a status the stream
    # was cut short, which must not pass for success.
    private def self.exit_with(result : Client::SessionProxy::Result) : NoReturn
      if error = result.error
        STDERR.puts "Error: #{Sanitize.text(error.message || "")}"
      elsif !result.status
        STDERR.puts "Warning: the session ended without reporting an exit status"
      end
      LibC.exit(Client::SessionProxy.exit_status(result))
    end

    private def self.run_keygen(args : Array(String)) : Nil
      # A word it does not know is refused: `keygen -f -i other` would otherwise
      # replace the default identity, which is not what was asked for.
      if unknown = args.find { |arg| !{"-f", "--force"}.includes?(arg) }
        STDERR.puts "Error: unexpected argument for keygen: #{unknown}"
        STDERR.puts "Usage: agesh keygen [-f]"
        LibC.exit(1)
      end
      force = !args.empty?
      identity_dir = File.expand_path(Constants::IDENTITY_DIR, home: true)
      identity_file = File.join(identity_dir, "identity")
      pubkey_file = File.join(identity_dir, "identity.pub")

      if File.exists?(identity_file) && !force
        STDERR.puts "Identity file already exists: #{identity_file}"
        STDERR.puts "Use -f to overwrite."
        LibC.exit(1)
      end

      # A key written through a link the user did not plant would land on some
      # other file, so the directory and the target are validated first and a
      # refusal is reported as one line, not a backtrace.
      public_key, fingerprint = begin
        Client::Identity.prepare_directory(identity_dir)
        new_secret, new_public = Crypto::PQKey.generate
        new_fingerprint = Crypto::PQKey.fingerprint(Crypto::PQKey.parse_public(new_public))
        Client::Identity.write_secret(identity_file, Client::Identity.file_contents(new_secret, new_public))
        Client::Identity.write_public(pubkey_file, new_public, force)
        {new_public, new_fingerprint}
      rescue ex : AgeSh::Error
        STDERR.puts "Error: #{ex.message}"
        LibC.exit(1)
      end

      puts "Generated post-quantum AGE identity:"
      puts "  Secret: #{identity_file}"
      puts "  Public: #{pubkey_file}"
      puts "  Fingerprint: #{fingerprint}"
      puts ""
      puts "Your public key (add this to the server's ~/.age/authorized_keys):"
      puts "  #{public_key}"
    end

    private def self.print_help(io : IO) : Nil
      io.puts <<-HELP
        agesh - AGE-encrypted terminal client (post-quantum keys)

        Usage:
          agesh [user@host] [options]
          agesh keygen [-f]     Create a post-quantum identity (age1pq1... public key)

        Options:
          -p, --port PORT       Server port (default: #{Constants::DEFAULT_PORT})
          -i, --identity FILE   Post-quantum identity file (default: ~/.age/identity)
          -H, --known-hosts FILE
                                Pinned server host keys (default: ~/.age/known_hosts)
              --strict-host-keys
                                Refuse a server whose host key is not pinned yet,
                                instead of pinning it (also AGESH_STRICT_HOST_KEYS=1)
          -v, --version         Show version
          -h, --help            Show this help
          --                    End of options; a host after it may start with '-'

        Examples:
          agesh user@host
          agesh user@host -p 2222
          agesh user@host -i ~/.age/work-identity
          agesh keygen
        HELP
    end
  end
end

AgeSh::ClientCLI.run(ARGV)
