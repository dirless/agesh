module AgeSh
  module Server
    # Handles a single client connection through the full protocol:
    # handshake -> auth -> session setup -> data channel proxy.
    class Connection
      # How long a session may take to go away once it has been told to.
      TEARDOWN_GRACE = 2.seconds

      @session_started = Atomic(Int32).new(0)

      # `key_paths` overrides where a user's authorized_keys is looked up. The
      # default reads it from the account's own home; a spec supplies its own so
      # it can authenticate without touching a real ~/.age. `on_authenticated` is
      # called once the client has proved its key, and never if it does not.
      # `user_lookup` replaces the passwd lookup of the session's account, so a
      # spec can give its own account another shell.
      def initialize(
        @socket : TCPSocket,
        @config : Config,
        @host_key : HostKey::Key,
        @key_paths : Proc(String, {String, LibC::UidT}?)? = nil,
        @on_authenticated : Proc(Nil)? = nil,
        @user_lookup : Proc(String, UserInfo?) = ->(name : String) { UserInfo.lookup(name) },
      )
      end

      # True once the data channel is running. The accept loop's pre-session
      # watchdog reads it to decide whether a connection is stuck in the
      # protocol or is simply an idle (legitimate) session.
      def session_started? : Bool
        @session_started.get == 1
      end

      private def mark_session_started : Nil
        @session_started.set(1)
      end

      # The authorized_keys file and owning uid of the account a session would
      # run as, or nil for an account with no home directory.
      private def default_key_paths : Proc(String, {String, LibC::UidT}?)
        Proc(String, {String, LibC::UidT}?).new do |uname|
          info = UserInfo.lookup(uname)
          home = info.try(&.home)
          next unless info && home
          {File.join(home, Constants::AUTHORIZED_KEYS_DIR, Constants::AUTHORIZED_KEYS_FILE), info.uid}
        end
      end

      def run : Nil
        # Phase 1: Handshake, which also makes the server prove it holds its
        # long-term host key to the client.
        handshake = Handshake.server(@socket, @host_key)
        transport = handshake.transport
        transcript = Crypto::Transcript.digest(
          handshake.client_pub, handshake.server_pub, @host_key.public_bytes, handshake.nonce
        )

        # Phase 2: Authentication. The resolver hands back the key file and the
        # uid of the account it belongs to, so authorization binds to the
        # account the session would run as rather than to whoever owns the home.
        key_paths = @key_paths || default_key_paths
        username = Authentication.server(transport, @socket, transcript, key_paths)
        @on_authenticated.try(&.call)

        # Look up the user
        user_info = @user_lookup.call(username)
        raise Error.new("User #{Sanitize.text(username)} not found") unless user_info

        # Phase 3: Read next message to determine session type
        encrypted_setup = Framer.read_message(@socket)
        _, setup_data = transport.recv_record(encrypted_setup)

        msg_type = setup_data[0]?

        # The pre-session protocol is over, so the read deadline set by the
        # caller must not outlive it: an idle session reads nothing for hours.
        @socket.read_timeout = nil

        # A refusal is the answer to the setup. Command sessions are held to
        # more than shell sessions, since they bypass the account's shell.
        command = msg_type == Constants::MSG_EXEC_SETUP
        if refusal = AccountPolicy.refusal(user_info, command)
          ready = Messages.write_session_ready(false, refusal)
          DataChannel.new(transport, @socket).send_frame(Constants::TAG_DATA, ready)
          Logger.warn("Session rejected for user=#{Sanitize.text(username)} shell=#{Sanitize.text(user_info.shell || "")}: #{refusal}")
          return
        end

        case msg_type
        when Constants::MSG_SESSION_SETUP
          handle_shell_session(transport, user_info, username, setup_data)
        when Constants::MSG_EXEC_SETUP
          handle_exec_session(transport, user_info, username, setup_data)
        else
          raise Error.new("Unknown session setup type: #{msg_type ? "0x#{msg_type.to_s(16)}" : "empty"}")
        end
      rescue ex : Exception
        Logger.error("Connection error: #{Sanitize.text(ex.message || "")}")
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
        channel = DataChannel.new(transport, @socket)

        # A malformed setup is refused over the protocol instead of being
        # raised: the client is waiting for a ready and would only see EOF. The
        # rejection is generic on purpose: the detail is for the server's log,
        # not for whoever sent the bad message.
        term_type, rows, cols, env = begin
          Messages.read_session_setup(setup_data)
        rescue ex : Error
          ready = Messages.write_session_ready(false, "Malformed session setup")
          channel.send_frame(Constants::TAG_DATA, ready) rescue nil
          Logger.info("Session rejected: malformed setup for user=#{Sanitize.text(username)}: #{Sanitize.text(ex.message || "")}")
          return
        end

        rows16 = PTY.clamp_dimension(rows)
        cols16 = PTY.clamp_dimension(cols)

        master_fd = -1
        begin
          master_fd, slave_path = PTY.allocate
          child_pid = UserSession.spawn_with_master(
            master_fd, slave_path, user_info, term_type, rows16.to_u32, cols16.to_u32, env
          )
        rescue ex
          LibC.close(master_fd) if master_fd >= 0
          ready = Messages.write_session_ready(false, "Failed to start shell")
          channel.send_frame(Constants::TAG_DATA, ready) rescue nil
          Logger.error("Shell spawn failed for user=#{Sanitize.text(username)}: #{Sanitize.text(ex.message || "")}")
          raise ex
        end

        # The shell is running now, which is the first moment the client can be
        # told the session is ready. Saying so before the spawn would turn a
        # spawn failure into an immediate EOF on the client.
        begin
          ready = Messages.write_session_ready(true)
          channel.send_frame(Constants::TAG_DATA, ready)
        rescue
          # The client is already gone. Nobody will ever read this PTY, so the
          # shell has to be killed and the master released here: proxy/2 has not
          # started yet and its ensure is the only other place that does it.
          LibC.close(master_fd) rescue nil
          ExecTeardown.terminate_child(child_pid, TEARDOWN_GRACE)
          Logger.info("Session aborted before it started: user=#{Sanitize.text(username)} pid=#{child_pid}")
          return
        end

        Logger.info("Session started: user=#{Sanitize.text(username)} pid=#{child_pid} term=#{Sanitize.text(term_type)} #{rows16}x#{cols16}")

        mark_session_started

        pty_io = IO::FileDescriptor.new(master_fd)
        # Keystrokes are a few bytes at a time: buffered writes would sit in the
        # 8 KiB buffer and the shell would never see them.
        pty_io.sync = true
        proxy(channel, transport, @socket, pty_io, master_fd, child_pid)
      end

      # Command execution session: pipes + exec (no PTY).
      private def handle_exec_session(
        transport : Transport::Session,
        user_info : UserInfo,
        username : String,
        setup_data : Bytes,
      ) : Nil
        channel = DataChannel.new(transport, @socket)

        # A malformed setup, including an empty argv, is refused over the
        # protocol instead of being raised: the client is waiting for a ready.
        # The detail stays in the server log.
        argv, env = begin
          Messages.read_exec_setup(setup_data)
        rescue ex : Error
          ready = Messages.write_session_ready(false, "Malformed exec setup")
          channel.send_frame(Constants::TAG_DATA, ready)
          Logger.info("Exec rejected: malformed setup for user=#{Sanitize.text(username)}: #{Sanitize.text(ex.message || "")}")
          return
        end

        # Check the program the argv actually names, before replying. The check
        # runs as the server but the program runs as this user, so it only
        # requires the file to exist and be executable for somebody.
        cmd_name = argv[0]
        unless ExecSession.command_exists?(cmd_name, env["PATH"]?)
          ready = Messages.write_session_ready(false, "#{Sanitize.text(cmd_name)}: command not found")
          channel.send_frame(Constants::TAG_DATA, ready)
          Logger.info("Exec rejected: #{Sanitize.text(cmd_name)} not found for user=#{Sanitize.text(username)}")
          return
        end

        begin
          exec_result = ExecSession.spawn_with_pipes(argv, user_info, env)
        rescue ex
          ready = Messages.write_session_ready(false, "Failed to start command")
          channel.send_frame(Constants::TAG_DATA, ready) rescue nil
          Logger.error("Exec failed: user=#{Sanitize.text(username)} error=#{Sanitize.text(ex.message || "")}")
          return
        end

        # Only a successful spawn may be reported as ready.
        begin
          ready = Messages.write_session_ready(true)
          channel.send_frame(Constants::TAG_DATA, ready)
        rescue
          # The client is gone before it could be told the session started, so
          # nothing will ever drive these pipes: close them and reap the command
          # here, since exec_proxy, which owns the fds, has not been entered.
          LibC.close(exec_result.stdin_fd) rescue nil
          LibC.close(exec_result.stdout_fd) rescue nil
          LibC.close(exec_result.stderr_fd) rescue nil
          ExecTeardown.terminate_child(exec_result.child_pid, TEARDOWN_GRACE, exec_result.group)
          exec_result.group.close
          Logger.info("Exec aborted before it started: user=#{Sanitize.text(username)} pid=#{exec_result.child_pid}")
          return
        end

        Logger.info("Exec started: user=#{Sanitize.text(username)} pid=#{exec_result.child_pid} cmd=#{Sanitize.text(argv.join(' '))}")

        mark_session_started

        exec_proxy(channel, transport, @socket, exec_result)
      end

      # Two-fiber proxy for PTY sessions.
      private def proxy(
        channel : DataChannel,
        transport : Transport::Session,
        socket : TCPSocket,
        pty_io : IO::FileDescriptor,
        master_fd : Int32,
        child_pid : Int32,
      ) : Nil
        done = Channel(Nil).new(2)

        # Fiber 1: PTY -> Socket (shell output)
        spawn do
          buf = Bytes.new(1 + Constants::MAX_PAYLOAD_SIZE)
          buf[0] = Constants::TAG_DATA
          loop do
            count = pty_io.read(buf[1, buf.size - 1])
            break if count == 0
            channel.send_prefaced(buf[0, 1 + count])
          end
        rescue ex
          Logger.debug("PTY->Socket fiber error: #{ex.message}")
        ensure
          done.send(nil) rescue nil
        end

        # A client that leaves while the shell is not reading is not seen by the
        # fiber below. Closing both ends stops both fibers.
        watcher = hangup_watcher(channel, socket) do
          pty_io.close rescue nil
          socket.close rescue nil
        end

        # Fiber 2: Socket -> PTY (client input)
        pump_pty_input(RecordReader.new(transport, socket), pty_io, master_fd, watcher, done)

        # When either direction stops, tear the session down instead of returning
        # with a fiber still using the PTY. Closing both ends is what unblocks the
        # other fiber: closing the PTY stops the reader, and closing the whole
        # socket (not just its read side) is what fails a write parked inside
        # Framer.write_frame. With only close_read that write never returns, so
        # the second wait below would hang and the fds would leak.
        done.receive
        pty_io.close rescue nil
        socket.close rescue nil
        unless ExecTeardown.receive_within(done, TEARDOWN_GRACE)
          Logger.debug("Proxy fiber did not stop within the teardown grace")
        end
        Logger.debug("Proxy loop ended")
      ensure
        watcher.try(&.stop)
        pty_io.try(&.close) rescue nil
        ExecTeardown.terminate_child(child_pid, TEARDOWN_GRACE)
      end

      private def pump_pty_input(
        reader : RecordReader,
        pty_io : IO::FileDescriptor,
        master_fd : Int32,
        watcher : HangupWatcher,
        done : Channel(Nil),
      ) : Nil
        spawn do
          dst = Bytes.new(Constants::MAX_RECORD_SIZE)
          loop do
            break unless read_socket_record(reader, dst, pty_io, master_fd, watcher)
          end
        rescue ex
          Logger.debug("Socket->PTY fiber error: #{ex.message}")
        ensure
          done.send(nil) rescue nil
        end
      end

      # Proxy for exec sessions (pipes, no PTY, no window resize).
      # Sends TAG_EXIT_CODE before closing so the client can propagate the exit status.
      #
      # Flow: Fiber 2 closes child stdin when the client sends TAG_SESSION_END (EOF),
      # which lets the child finish and close its stdout/stderr. The stdout and stderr
      # fibers then read EOF and each signal done. The child is reaped on its own
      # fiber, and the exit code goes out once the pumps have drained and the child
      # has exited. stdout (TAG_DATA) carries the binary protocol stream and stderr
      # (TAG_STDERR) is forwarded separately so it can't corrupt that stream.
      private def exec_proxy(
        channel : DataChannel,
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

        # Multiple fibers (stdout, stderr, exit code) write to the socket, and
        # the channel serialises them so the transport counter order matches the
        # wire order — otherwise the client decrypts records with the wrong nonce.
        send_locked = ->(tag : UInt8, payload : Bytes) { channel.send_frame(tag, payload) }
        send_prefaced_locked = ->(framed : Bytes) { channel.send_prefaced(framed) }

        # Fiber 1: child stdout -> Socket (binary protocol stream). Signals done on EOF.
        pump_output(stdout_io, Constants::TAG_DATA, done, send_prefaced_locked, "Exec stdout->Socket")

        # Fiber 1b: child stderr -> Socket (separate channel). Signals done on EOF.
        pump_output(stderr_io, Constants::TAG_STDERR, done, send_prefaced_locked, "Exec stderr->Socket")

        # Fiber 2: Socket -> child stdin.
        # On TAG_SESSION_END or error, closes child stdin so the child gets EOF.
        # An end that is not the client's explicit session end is a disconnect,
        # and is reported so the teardown does not wait on a session nobody is
        # left to read: see `ExecTeardown.abandon_after_disconnect`.
        # The watcher covers the disconnect the pump cannot see: one that
        # happens while the child is not reading, or after the session end.
        disconnected = Channel(Nil).new(2)
        watcher = hangup_watcher(channel, socket) { disconnected.send(nil) }
        pump_input(transport, socket, stdin_io, disconnected, watcher)

        # Reap the child on its own fiber so its exit can end the teardown even
        # while a pump is still parked on a pipe that a grandchild inherited.
        exited = Channel(Int32?).new(1)
        spawn do
          exited.send(UserSession.wait(exec_result.child_pid))
        rescue ex
          Logger.debug("Exec wait fiber error: #{ex.message}")
          exited.send(nil)
        end

        status = ExecTeardown.await_exec_end(
          done, exited, exec_result.child_pid, grace: TEARDOWN_GRACE, disconnected: disconnected,
          group: exec_result.group
        )
        Logger.debug("Exec proxy loop ended")
      ensure
        watcher.try(&.stop)
        # Closing a pump's IO is what stops one that had to be abandoned: the
        # read wakes with IO::Error, so no pump can keep using an fd number the
        # next connection may have been given.
        stdout_io.try(&.close) rescue nil
        stderr_io.try(&.close) rescue nil
        stdin_io.try(&.close) rescue nil
        exec_result.group.close
        report_exit_code(status, send_locked)
      end

      private def pump_output(
        io : IO::FileDescriptor,
        tag : UInt8,
        done : Channel(Nil),
        send_prefaced : Proc(Bytes, Nil),
        label : String,
      ) : Nil
        spawn do
          Pipeline.run(io, prefix: 1) do |chunk|
            chunk[0] = tag
            send_prefaced.call(chunk)
          end
        rescue ex
          Logger.debug("#{label} fiber error: #{ex.message}")
        ensure
          done.send(nil) rescue nil
        end
      end

      private def pump_input(
        transport,
        socket : TCPSocket,
        stdin_io : IO::FileDescriptor,
        disconnected : Channel(Nil),
        watcher : HangupWatcher,
      ) : Nil
        spawn do
          reader = RecordReader.new(transport, socket)
          clean_end = true
          fill = ->(buffer : Bytes) do
            payload, clean = read_exec_socket_payload(reader, buffer)
            clean_end = clean
            payload
          end
          Pipeline.run_filled(fill) do |chunk|
            watcher.writing { stdin_io.write(chunk) }
          end
        rescue ex
          Logger.debug("Exec stdin pump error: #{ex.message}")
          clean_end = false
        ensure
          # The pump owns this IO: closing it here is what gives the child EOF.
          stdin_io.close rescue nil
          # A pump that stopped for any reason other than the client's own
          # session end means the socket is gone: the session cannot finish on
          # its own once the child stops reading, so teardown has to be told.
          unless clean_end
            disconnected.send(nil) rescue nil
          end
        end
      end

      private def hangup_watcher(channel : DataChannel, socket : TCPSocket, &on_hangup : -> Nil) : HangupWatcher
        heartbeat = -> { channel.send_frame(Constants::TAG_DATA, Bytes.empty) }
        watcher = HangupWatcher.new(socket, heartbeat, on_hangup)
        watcher.start
        watcher
      end

      private def report_exit_code(status : Int32?, send_locked : Proc(UInt8, Bytes, Nil)?) : Nil
        return unless status

        code = UserSession.exit_code(status)
        Logger.debug("Exec exited with code #{code}")
        payload = Bytes.new(1)
        payload[0] = code.to_u8
        if sf = send_locked
          sf.call(Constants::TAG_EXIT_CODE, payload) rescue nil
        end
      end

      private def read_socket_record(
        reader : RecordReader,
        dst : Bytes,
        pty_io : IO::FileDescriptor,
        master_fd : Int32,
        watcher : HangupWatcher,
      ) : Bool
        record = reader.next(dst)
        return false unless record
        tag, payload = record

        # A resize for a PTY that is already gone has nothing to apply.
        resize = ->(bytes : Bytes) { handle_resize(bytes, master_fd) unless pty_io.closed? }
        watcher.writing { DataTags.dispatch(tag, payload, pty_io, resize) }
      end

      # Reads decrypted exec data records into `dst` (a whole plaintext record)
      # and returns the next payload together with whether the stream ended the
      # way the client asked it to. A nil payload means the pump stops: `true`
      # is a TAG_SESSION_END, `false` is a disconnect (clean EOF, a truncated or
      # failed record, or a tag the pump cannot use). A record carrying any other
      # tag is logged and skipped, never handed on as an empty chunk.
      private def read_exec_socket_payload(reader : RecordReader, dst : Bytes) : {Bytes?, Bool}
        loop do
          record = reader.next(dst)
          return {nil, false} unless record
          tag, payload = record

          case tag
          when Constants::TAG_DATA
            return {payload, false}
          when Constants::TAG_SESSION_END
            return {nil, true}
          else
            Logger.warn("Unknown data channel tag in exec mode: #{tag}")
          end
        end
      end

      # Applies a resize frame. A short payload and values outside the UInt16
      # range are ignored or clamped: a resize is advisory, so a malformed
      # frame must not end the session.
      private def handle_resize(payload : Bytes, master_fd : Int32) : Nil
        size = PTY.apply_resize_payload(master_fd, payload)
        return unless size
        Logger.debug("Window resize: #{size[0]}x#{size[1]}")
      rescue ex : Error
        Logger.debug("Ignoring failed window resize: #{ex.message}")
      end
    end

    # Closes connections that have not reached a session by their deadline.
    #
    # One monitor fiber serves every connection instead of one sleeper per
    # connection. A peer that connects and drops would otherwise leave its
    # sleeper alive for the whole deadline, holding the connection and socket it
    # captured, so a churning client could accumulate sleepers at
    # connections-per-second times the deadline while the connection limits only
    # ever counted the live ones.
    class PreSessionWatchdog
      # How often expiry is checked. It bounds how late a close can be, not how
      # long a stuck connection is given.
      SWEEP_INTERVAL = 1.second

      private record Waiter,
        connection : Connection,
        socket : TCPSocket,
        label : String,
        expires_at : Time::Instant

      @waiters = [] of Waiter
      @mutex = Mutex.new

      def initialize(@deadline : Time::Span, @sweep : Time::Span = SWEEP_INTERVAL)
      end

      # Number of connections still waiting for a session. A connection that
      # finished, or that has been swept, is no longer kept, so this stays
      # bounded by the number of connections actually in flight.
      def size : Int32
        @mutex.synchronize { @waiters.size }
      end

      # Starts watching `connection`: after `deadline` it is closed unless a
      # session has started or `unwatch` has removed it.
      def watch(connection : Connection, socket : TCPSocket, label : String) : Nil
        expires_at = Time.instant + @deadline
        @mutex.synchronize { @waiters << Waiter.new(connection, socket, label, expires_at) }
      end

      # Stops watching `connection`; call this whenever it stops, so a failed
      # connection does not stay registered until its deadline.
      def unwatch(connection : Connection) : Nil
        @mutex.synchronize { @waiters.reject!(&.connection.same?(connection)) }
      end

      # Sweeps forever. One of these runs per listener, for the life of the
      # process.
      def run : Nil
        loop do
          sleep @sweep
          close_expired
        end
      end

      # Closes the connections whose deadline has passed, unless they got a
      # session in the meantime: an idle session is legitimate and never timed.
      def close_expired : Nil
        now = Time.instant
        expired = @mutex.synchronize do
          due, waiting = @waiters.partition { |waiter| waiter.expires_at <= now }
          @waiters = waiting
          due
        end

        expired.each do |waiter|
          next if waiter.connection.session_started?
          Logger.warn("Closing connection from #{waiter.label}: no session within #{@deadline}")
          waiter.socket.close rescue nil
        end
      end
    end
  end
end
