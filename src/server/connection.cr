module AgeSh
  module Server
    # Handles a single client connection through the full protocol:
    # handshake -> auth -> session setup -> data channel proxy.
    class Connection
      def initialize(@socket : TCPSocket, @config : Config)
      end

      def run : Nil
        # Phase 1: Handshake
        _, transport = Handshake.server(@socket)

        # Phase 2: Authentication
        key_resolver = Proc(String, String?).new do |uname|
          info = UserInfo.lookup(uname)
          next "" unless info
          if home = info.home
            File.join(home, Constants::AUTHORIZED_KEYS_DIR, Constants::AUTHORIZED_KEYS_FILE)
          end
        end
        username = Authentication.server(transport, @socket, key_resolver)

        # Look up the user
        user_info = UserInfo.lookup(username)
        raise Error.new("User #{username} not found") unless user_info

        # Phase 3: Read next message to determine session type
        encrypted_setup = Framer.read_message(@socket)
        _, setup_data = transport.recv_record(encrypted_setup)

        msg_type = setup_data[0]?

        case msg_type
        when Constants::MSG_SESSION_SETUP
          handle_shell_session(transport, user_info, username, setup_data)
        when Constants::MSG_EXEC_SETUP
          handle_exec_session(transport, user_info, username, setup_data)
        else
          raise Error.new("Unknown session setup type: #{msg_type ? "0x#{msg_type.to_s(16)}" : "empty"}")
        end
      rescue ex : Exception
        Logger.error("Connection error: #{ex.message}")
      ensure
        @socket.close rescue nil
      end

      # Interactive shell session: PTY + forked shell.
      private def handle_shell_session(
        transport : Transport::Session,
        user_info : UserInfo,
        username : String,
        setup_data : Bytes,
      ) : Nil
        term_type, rows, cols, env = Messages.read_session_setup(setup_data)

        # Confirm readiness
        ready = Messages.write_session_ready(true)
        encrypted_ready = transport.send_record(Constants::TAG_DATA, ready)
        Framer.write_message(@socket, encrypted_ready)

        # Allocate PTY and spawn shell
        master_fd, slave_path = PTY.allocate
        begin
          child_pid = UserSession.spawn_with_master(
            master_fd, slave_path, user_info, term_type, rows, cols, env
          )
        rescue ex
          LibC.close(master_fd) rescue nil
          raise ex
        end

        Logger.info("Session started: user=#{username} pid=#{child_pid} term=#{term_type} #{rows}x#{cols}")

        pty_io = IO::FileDescriptor.new(master_fd)
        proxy(transport, @socket, pty_io, master_fd, child_pid)
      end

      # Command execution session: pipes + exec (no PTY).
      private def handle_exec_session(
        transport : Transport::Session,
        user_info : UserInfo,
        username : String,
        setup_data : Bytes,
      ) : Nil
        command, env = Messages.read_exec_setup(setup_data)

        # Check if the command exists before replying
        cmd_name = command.split(' ', 2)[0]?
        if cmd_name && !ExecSession.command_exists?(cmd_name)
          ready = Messages.write_session_ready(false, "#{cmd_name}: command not found")
          encrypted_ready = transport.send_record(Constants::TAG_DATA, ready)
          Framer.write_message(@socket, encrypted_ready)
          Logger.info("Exec rejected: #{cmd_name} not found for user=#{username}")
          return
        end

        # Confirm readiness
        ready = Messages.write_session_ready(true)
        encrypted_ready = transport.send_record(Constants::TAG_DATA, ready)
        Framer.write_message(@socket, encrypted_ready)

        exec_result = ExecSession.spawn_with_pipes(command, user_info, env)
        Logger.info("Exec started: user=#{username} pid=#{exec_result.child_pid} cmd=#{command}")

        exec_proxy(transport, @socket, exec_result)
      end

      # Two-fiber proxy for PTY sessions.
      private def proxy(
        transport : Transport::Session,
        socket : TCPSocket,
        pty_io : IO::FileDescriptor,
        master_fd : Int32,
        child_pid : Int32,
      ) : Nil
        done = Channel(Nil).new(2)

        # Fiber 1: PTY -> Socket (shell output)
        spawn do
          buf = Bytes.new(Constants::MAX_PAYLOAD_SIZE)
          loop do
            count = pty_io.read(buf)
            break if count == 0
            payload = buf[0, count]
            encrypted = transport.send_record(Constants::TAG_DATA, payload)
            Framer.write_record(socket, encrypted)
          end
        rescue ex
          Logger.debug("PTY->Socket fiber error: #{ex.message}")
        ensure
          done.send(nil) rescue nil
        end

        # Fiber 2: Socket -> PTY (client input)
        spawn do
          loop do
            break unless read_socket_record(transport, socket, pty_io, master_fd)
          end
        rescue IO::Error
        ensure
          done.send(nil) rescue nil
        end

        # When either direction stops, tear the session down instead of returning
        # with a fiber still using the PTY: closing pty_io stops the PTY reader and
        # the socket's read side stops the other fiber, so both are joined before
        # the fds are released and possibly reused by the next connection.
        done.receive
        pty_io.close
        socket.close_read rescue nil
        done.receive
        Logger.debug("Proxy loop ended")
      ensure
        pty_io.try(&.close) rescue nil
        UserSession.wait(child_pid) rescue nil
      end

      # Proxy for exec sessions (pipes, no PTY, no window resize).
      # Sends TAG_EXIT_CODE before closing so the client can propagate the exit status.
      #
      # Flow: Fiber 2 closes child stdin when the client sends TAG_SESSION_END (EOF),
      # which lets the child finish and close its stdout/stderr. The stdout and stderr
      # fibers then read EOF and each signal done. Once both have drained, we send the
      # exit code. stdout (TAG_DATA) carries the binary protocol stream and stderr
      # (TAG_STDERR) is forwarded separately so it can't corrupt that stream.
      private def exec_proxy(
        transport : Transport::Session,
        socket : TCPSocket,
        exec_result : ExecSession::ExecResult,
      ) : Nil
        done = Channel(Nil).new(2)
        stdout_io = IO::FileDescriptor.new(exec_result.stdout_fd)
        stderr_io = IO::FileDescriptor.new(exec_result.stderr_fd)
        stdin_io = IO::FileDescriptor.new(exec_result.stdin_fd)
        # The pump writes whatever the client sends, when it sends it: buffering
        # would hold small writes back until the buffer fills.
        stdin_io.sync = true

        # Multiple fibers (stdout, stderr, exit code) write to the socket. Encrypt
        # and write under one lock so the transport counter order matches the wire
        # order — otherwise the client decrypts records against the wrong nonce.
        write_mutex = Mutex.new
        send_frame = ->(tag : UInt8, payload : Bytes) do
          write_mutex.synchronize do
            encrypted = transport.send_record(tag, payload)
            Framer.write_record(socket, encrypted)
          end
        end

        # Fiber 1: child stdout -> Socket (binary protocol stream). Signals done on EOF.
        pump_output(stdout_io, Constants::TAG_DATA, done, send_frame, "Exec stdout->Socket")

        # Fiber 1b: child stderr -> Socket (separate channel). Signals done on EOF.
        pump_output(stderr_io, Constants::TAG_STDERR, done, send_frame, "Exec stderr->Socket")

        # Fiber 2: Socket -> child stdin.
        # On TAG_SESSION_END or error, closes child stdin so the child gets EOF.
        pump_input(transport, socket, stdin_io)

        # Block until both stdout and stderr are fully drained. The stdin pump is
        # not joined: a command can exit while the client still has data to send,
        # and closing the IO below is what stops its next write. Every fiber here
        # works through IO objects this method owns (and closes), so a pump that
        # outlives the connection can never close an fd number the OS handed to
        # the next connection.
        2.times { done.receive }
        Logger.debug("Exec proxy loop ended")
      ensure
        stdout_io.try(&.close) rescue nil
        stderr_io.try(&.close) rescue nil
        status = UserSession.wait(exec_result.child_pid) rescue nil
        report_exit_code(status, send_frame)
      end

      private def pump_output(
        io : IO::FileDescriptor,
        tag : UInt8,
        done : Channel(Nil),
        send_frame : Proc(UInt8, Bytes, Nil),
        label : String,
      ) : Nil
        spawn do
          Pipeline.run(io) do |chunk|
            send_frame.call(tag, chunk)
          end
        rescue ex
          Logger.debug("#{label} fiber error: #{ex.message}")
        ensure
          done.send(nil) rescue nil
        end
      end

      private def pump_input(transport, socket : TCPSocket, stdin_io : IO::FileDescriptor) : Nil
        spawn do
          ciphertext = Bytes.new(Constants::MAX_RECORD_SIZE)
          fill = ->(buffer : Bytes) { read_exec_socket_payload(transport, socket, ciphertext, buffer) }
          Pipeline.run_filled(fill) do |chunk|
            stdin_io.write(chunk)
          end
        rescue IO::Error
        ensure
          # The pump owns this IO: closing it here is what gives the child EOF.
          stdin_io.close rescue nil
        end
      end

      private def report_exit_code(status : Int32?, send_frame : Proc(UInt8, Bytes, Nil)?) : Nil
        return unless status

        code = UserSession.exit_code(status)
        Logger.debug("Exec exited with code #{code}")
        payload = Bytes.new(1)
        payload[0] = code.to_u8
        if sf = send_frame
          sf.call(Constants::TAG_EXIT_CODE, payload) rescue nil
        end
      end

      private def read_socket_record(
        transport,
        io : IO,
        pty_io : IO::FileDescriptor,
        master_fd : Int32,
      ) : Bool
        len_buf = Bytes.new(4)
        return false unless Framer.read_exact(io, len_buf)
        length = IO::ByteFormat::BigEndian.decode(UInt32, len_buf)
        return false if length == 0 || length > Constants::MAX_RECORD_SIZE

        record = Bytes.new(length)
        return false unless Framer.read_exact(io, record)

        tag, payload = transport.recv_record(record)

        case tag
        when Constants::TAG_DATA
          pty_io.write(payload)
        when Constants::TAG_WINDOW_RESIZE
          handle_resize(payload, master_fd)
        when Constants::TAG_SESSION_END
          return false
        else
          Logger.warn("Unknown data channel tag: #{tag}")
        end
        true
      end

      # Read one decrypted exec data record into `dst`, returning its payload as
      # a slice of `dst`, or nil on EOF or session end. `ciphertext` holds the
      # wire record and must be MAX_RECORD_SIZE bytes; `dst` must hold a whole
      # plaintext record, tag byte included.
      private def read_exec_socket_payload(
        transport,
        io : IO,
        ciphertext : Bytes,
        dst : Bytes,
      ) : Bytes?
        return unless Framer.read_exact(io, ciphertext[0, 4])
        length = IO::ByteFormat::BigEndian.decode(UInt32, ciphertext[0, 4])
        return if length == 0 || length > Constants::MAX_RECORD_SIZE

        record = ciphertext[0, length]
        return unless Framer.read_exact(io, record)

        tag, payload = transport.recv_record(record, dst)

        case tag
        when Constants::TAG_DATA
          payload
        when Constants::TAG_SESSION_END
          nil
        else
          Logger.warn("Unknown data channel tag in exec mode: #{tag}")
          dst[0, 0]
        end
      end

      private def handle_resize(payload : Bytes, master_fd : Int32) : Nil
        raise Error.new("Resize payload too small") if payload.size < 8
        rows = IO::ByteFormat::BigEndian.decode(UInt32, payload[0, 4])
        cols = IO::ByteFormat::BigEndian.decode(UInt32, payload[4, 4])
        PTY.set_winsize(master_fd, rows, cols)
        Logger.debug("Window resize: #{rows}x#{cols}")
      end
    end
  end
end
