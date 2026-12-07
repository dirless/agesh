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

      socket : TCPSocket? = nil
      begin
        socket = TCPSocket.new(config.host, config.port, connect_timeout: CONNECT_TIMEOUT)
        socket.tcp_nodelay = true
        socket.read_timeout = PROTOCOL_TIMEOUT

        # Phases 1-3 run under one absolute deadline: a peer that dribbles bytes
        # just inside every per-read timeout still cannot hold the client for
        # longer than HANDSHAKE_TIMEOUT, because the watchdog closes the socket.
        transport, term_type, rows, cols = Deadline.run(socket, HANDSHAKE_TIMEOUT) do
          # Phase 1: Handshake, with the server's host key pinned in known_hosts.
          # A host key that changed aborts here, before any credentials are sent.
          known_hosts = Client::KnownHosts.new(File.expand_path(config.known_hosts_file))
          session, transcript = Client::Connect.establish(socket, config.host, config.port, known_hosts)

          # Phase 2: Authenticate
          Authentication.client(session, socket, transcript, config.username,
            identity.public_key, identity.secret_bytes, identity.public_bytes)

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
        AgeSh::Client::Terminal.raw do
          proxy(transport, socket, stdin_io, stdout_io)
        end
      rescue ex : IO::TimeoutError
        STDERR.puts "Error: connection to #{config.host}:#{config.port} timed out (#{ex.message})"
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

    # Two-fiber proxy: one reads stdin and writes socket, one reads socket and
    # writes stdout. Whichever fiber stops first ends the proxy.
    private def self.proxy(
      transport : Transport::Session,
      socket : TCPSocket,
      stdin : IO::FileDescriptor,
      stdout : IO::FileDescriptor,
    ) : Nil
      done = Channel(Nil).new(2)
      writer = Client::Writer.new(transport, socket)
      failure = Client::Failure.new

      # Fiber 1: stdin -> socket
      spawn do
        buf = Bytes.new(1 + Constants::MAX_PAYLOAD_SIZE)
        buf[0] = Constants::TAG_DATA
        loop do
          count = stdin.read(buf[1, buf.size - 1])
          break if count == 0
          writer.send_prefaced(buf[0, 1 + count])
        end
      rescue ex
        failure.record(ex) unless ex.is_a?(IO::Error)
      ensure
        writer.send_session_end
        done.send(nil) rescue nil
      end

      # Fiber 2: socket -> stdout
      spawn do
        reader = RecordReader.new(transport, socket)
        dst = Bytes.new(Constants::MAX_RECORD_SIZE)
        loop do
          break unless read_socket_record(reader, dst, stdout)
        end
      rescue ex
        failure.record(ex) unless ex.is_a?(IO::Error)
      ensure
        done.send(nil) rescue nil
      end

      # SIGWINCH -> resize. Crystal runs a trap on a fiber of its own, so the
      # handler can take the writer mutex like any other fiber. A failing resize
      # must not take the session down, but it is worth a line: a silent rescue
      # would hide a real handler bug.
      Signal::WINCH.trap do
        AgeSh::Client::Terminal.update_winsize
        rows, cols = AgeSh::Client::Terminal.winsize
        send_resize(writer, rows, cols)
      rescue ex
        Logger.debug("SIGWINCH handler failed: #{ex.message}")
      end

      # Block until one direction signals done, then drop the trap and close the
      # socket so the other fiber cannot keep the process waiting on it.
      begin
        done.receive
      ensure
        Signal::WINCH.reset
        socket.close rescue nil
      end

      if ex = failure.get
        raise ex
      end
      Logger.debug("Proxy ended")
    end

    private def self.read_socket_record(reader : RecordReader, dst : Bytes, stdout : IO::FileDescriptor) : Bool
      record = reader.next(dst)
      return false unless record
      tag, payload = record

      case tag
      when Constants::TAG_DATA
        stdout.write(payload)
        stdout.flush
      when Constants::TAG_SESSION_END
        return false
      else
        Logger.warn("Unknown data channel tag: #{tag}")
      end
      true
    end

    private def self.send_resize(writer : Client::Writer, rows : UInt32, cols : UInt32) : Nil
      payload = Bytes.new(8)
      IO::ByteFormat::BigEndian.encode(rows, payload[0, 4])
      IO::ByteFormat::BigEndian.encode(cols, payload[4, 4])
      writer.send_frame(Constants::TAG_WINDOW_RESIZE, payload)
    end

    private def self.run_keygen(args : Array(String)) : Nil
      force = args.includes?("-f") || args.includes?("--force")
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
      keypair = begin
        Client::Identity.prepare_directory(identity_dir)
        pair = Age.keygen
        Client::Identity.write_secret(identity_file, pair.secret_key.value)
        Client::Identity.write_public(pubkey_file, pair.public_key.value, force)
        pair
      rescue ex : AgeSh::Error
        STDERR.puts "Error: #{ex.message}"
        LibC.exit(1)
      end

      puts "Generated AGE identity:"
      puts "  Secret: #{identity_file}"
      puts "  Public: #{pubkey_file}"
      puts ""
      puts "Your public key (add this to the server's ~/.age/authorized_keys):"
      puts "  #{keypair.public_key.value}"
    end

    private def self.print_help(io : IO) : Nil
      io.puts <<-HELP
        agesh - AGE-encrypted terminal client

        Usage:
          agesh [user@host] [options]
          agesh keygen [-f]

        Options:
          -p, --port PORT       Server port (default: #{Constants::DEFAULT_PORT})
          -i, --identity FILE   Identity file (default: ~/.age/identity)
          -H, --known-hosts FILE
                                Pinned server host keys (default: ~/.age/known_hosts)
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
