module AgeSh
  module Server
    # Handles a single client connection through the full protocol:
    # handshake -> auth -> session setup -> data channel proxy.
    class Connection
      # How long a session may take to go away once it has been told to.
      TEARDOWN_GRACE = 2.seconds

      # The connection error line is rate-limited per reason like the listener's
      # refusal lines, so a flood of failed handshakes costs one line per
      # interval, with a count. The listener hands every connection the throttle
      # of its own; a connection built without one falls back to this one.
      ERROR_LOG = LogThrottle.new(60.seconds)

      @session_started = Atomic(Int32).new(0)

      # `key_paths` overrides where a user's authorized_keys is looked up. The
      # default reads it from the account's own home; a spec supplies its own so
      # it can authenticate without touching a real ~/.age. `on_authenticated` is
      # called once the client has proved its key, and never if it does not.
      # `on_policy_refusal` is called when an authenticated session is then
      # refused by the access or account policy, so the listener can charge the
      # source the penalty a policy-denied key holder would otherwise cycle
      # refused connections without. `user_lookup` replaces the passwd lookup of
      # the session's account, so a spec can give its own account another shell.
      # The default asks a helper thread, and gives up when the connection is
      # closed. `peer` is the client's address for the log lines; by default it
      # is read here, while the socket is still open. `source` is the source key
      # the auth attempt line is throttled under; the listener knows it, a bare
      # connection has only the peer address. `error_log` and `attempt_log`
      # rate-limit the session, connection error and per-auth-attempt lines, and
      # `error_log` also rate-limits the account-policy refusal lines.
      def initialize(
        @socket : TCPSocket,
        @config : Config,
        @host_key : HostKey::Key,
        @key_paths : Proc(String, {String, LibC::UidT}?)? = nil,
        @on_authenticated : Proc(Nil)? = nil,
        @user_lookup : Proc(String, UserInfo?)? = nil,
        peer : String? = nil,
        source : String? = nil,
        error_log : LogThrottle = ERROR_LOG,
        attempt_log : LogThrottle = Authentication::ATTEMPT_LOG,
        @on_policy_refusal : Proc(Nil)? = nil,
      )
        @peer = Sanitize.text(peer || Connection.peer_of(@socket))
        @source = source
        @error_log = error_log
        @attempt_log = attempt_log
      end

      # A peer that has already reset its connection has no address to report.
      protected def self.peer_of(socket : TCPSocket) : String
        socket.remote_address.to_s
      rescue Socket::Error | IO::Error
        "unknown"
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

      # The authorized_keys file and owning uid of `account`, or nil for an
      # account with no home directory. A relative home is refused like a
      # missing one: the key path joined onto it would resolve against the
      # server's working directory, not the account's.
      private def key_file(account : UserInfo?) : {String, LibC::UidT}?
        home = account.try(&.home)
        return unless account && home
        return unless home.starts_with?('/')
        {File.join(home, Constants::AUTHORIZED_KEYS_DIR, Constants::AUTHORIZED_KEYS_FILE), account.uid}
      end

      # The passwd lookup: a helper thread's, unless a spec supplied its own.
      private def account_lookup : Proc(String, UserInfo?)
        @user_lookup || ->(name : String) { UserInfo.lookup(name, -> { @socket.closed? }) }
      end

      # A record that is not sealed under the data tag is refused, like the
      # authentication ones: a peer must not be able to slip a session-end,
      # exit-code, rekey or undefined tag into the setup phase.
      private def check_setup_tag(tag : UInt8) : Nil
        tag == Constants::TAG_DATA || raise Error.new("Session setup failed: unexpected record tag 0x#{tag.to_s(16)}")
      end

      def run : Nil
        # Phase 1: Handshake, which also makes the server prove it holds its
        # long-term host key to the client.
        handshake = Handshake.server(@socket, @host_key)
        transport = handshake.transport
        transcript = handshake.transcript

        # Phase 2: Authentication. The resolver hands back the key file and the
        # uid of the account it belongs to, so authorization binds to the
        # account the session would run as rather than to whoever owns the home.
        # The account is looked up once, so the record whose key file authorized
        # the login is the very one the session runs as.
        account : UserInfo? = nil
        lookup = account_lookup
        resolver = Proc(String, {String, LibC::UidT}?).new do |name|
          account = lookup.call(name)
          (paths = @key_paths) ? paths.call(name) : key_file(account)
        end
        claimed = Authentication.server(transport, @socket, transcript, resolver, @peer, source: @source, attempt_log: @attempt_log)
        @on_authenticated.try(&.call)

        user_info = account
        raise Error.new("User #{Sanitize.text(claimed)} not found") unless user_info
        username = user_info.username

        # Phase 3: Read next message to determine session type
        encrypted_setup = Framer.read_message(@socket)
        tag, setup_data = transport.recv_record(encrypted_setup)
        check_setup_tag(tag)

        msg_type = setup_data[0]?

        # The pre-session protocol is over, so the read deadline set by the
        # caller must not outlive it: an idle session reads nothing for hours.
        @socket.read_timeout = nil

        # A refusal is the answer to the setup. Command sessions are held to
        # more than shell sessions, since they bypass the account's shell. The
        # source is charged a penalty for a policy refusal through
        # `on_policy_refusal`: the connection authenticated, so without it a
        # policy-denied key holder could cycle refused connections with no
        # backoff at all.
        command = msg_type == Constants::MSG_EXEC_SETUP
        closed = -> { @socket.closed? }
        return if refuse_session(transport, user_info, username, command, closed)

        case msg_type
        when Constants::MSG_SESSION_SETUP
          handle_shell_session(transport, user_info, username, setup_data, closed)
        when Constants::MSG_EXEC_SETUP
          handle_exec_session(transport, user_info, username, setup_data, closed)
        else
          raise Error.new("Unknown session setup type: #{msg_type ? "0x#{msg_type.to_s(16)}" : "empty"}")
        end
      rescue ex : Exception
        log_connection_error("Connection error from #{@peer}: #{Sanitize.text(ex.message || "")}")
      ensure
        @socket.close rescue nil
        # The session keys go with the session, so that a later compromise of
        # this long-lived process does not open traffic recorded earlier.
        transport.try(&.wipe)
      end

      # Refuses the session over the protocol and logs the reason when the
      # account may not have one, or false when it may. The refusal write is
      # rescued locally: a peer that left before the refusal reaches it must
      # not skip the forensic line.
      private def refuse_session(transport : Transport::Session, user_info : UserInfo,
                                 username : String, command : Bool, closed : Proc(Bool)) : Bool
        if reason = @config.access.denial(user_info) { AccessPolicy.group_names(user_info, closed) }
          send_refusal(transport, Messages.write_session_ready(false, AccessPolicy::REFUSAL))
          log_session_line("session-denied", "Session rejected from #{@peer}: user=#{Sanitize.text(username)}: #{reason}", :warn)
          @on_policy_refusal.try(&.call)
          return true
        end
        if reason = AccountPolicy.refusal(user_info, command, @config.nologin_path, @config.access.permit_locked?, closed, log: @error_log)
          send_refusal(transport, Messages.write_session_ready(false, reason))
          log_session_line("session-refused", "Session rejected from #{@peer}: user=#{Sanitize.text(username)} shell=#{Sanitize.text(user_info.shell || "")}: #{reason}", :warn)
          @on_policy_refusal.try(&.call)
          return true
        end
        false
      end

      # The refusal reaches the peer while it is still there; the caller
      # writes the forensic line either way.
      private def send_refusal(transport : Transport::Session, ready : Bytes) : Nil
        DataChannel.new(transport, @socket).send_frame(Constants::TAG_DATA, ready) rescue nil
      end

      # Writes the connection error line unless this reason was logged within
      # the interval; the line that gets through says how many similar ones
      # were swallowed, so a flood of failed handshakes stays cheap to log.
      private def log_connection_error(message : String) : Nil
        return unless line = @error_log.line("connection-error", message, forensic: true)
        Logger.error(line)
      end

      # Writes a session line unless `key` was logged within the interval; the
      # line that gets through says how many similar ones were swallowed. The
      # keys are fixed forensic keys, so a peer that churns one kind of
      # session cannot evict the lines of another, and `level` picks the log
      # level, as in `Logger`.
      private def log_session_line(key : String, message : String, level : Symbol = :info) : Nil
        return unless line = @error_log.line(key, message, forensic: true)
        case level
        when :warn
          Logger.warn(line)
        when :error
          Logger.error(line)
        else
          Logger.info(line)
        end
      end

      # Interactive shell session: PTY + forked shell.
      private def handle_shell_session(
        transport : Transport::Session,
        user_info : UserInfo,
        username : String,
        setup_data : Bytes,
        closed : Proc(Bool),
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
          log_session_line("session-malformed-setup", "Session rejected: malformed setup for user=#{Sanitize.text(username)}: #{Sanitize.text(ex.message || "")}")
          return
        end

        rows16 = PTY.clamp_dimension(rows)
        cols16 = PTY.clamp_dimension(cols)

        master_fd = -1
        group : ProcessGroup? = nil
        begin
          master_fd, slave_path = PTY.allocate
          child_pid = UserSession.spawn_with_master(
            master_fd, slave_path, user_info, term_type, rows16.to_u32, cols16.to_u32, env, closed
          )
          # Straight after the fork, before anything yields: the pidfd pins the
          # child's process group even if the runtime reaps the child first, so
          # the abort path below can signal the group through it.
          group = ProcessGroup.new(child_pid)
        rescue ex
          group.try(&.close)
          LibC.close(master_fd) if master_fd >= 0
          ready = Messages.write_session_ready(false, "Failed to start shell")
          channel.send_frame(Constants::TAG_DATA, ready) rescue nil
          log_session_line("shell-spawn-failed", "Shell spawn failed for user=#{Sanitize.text(username)}: #{Sanitize.text(ex.message || "")}", :error)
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
          # The group is terminated before the master is released: closing the
          # master first can kill the shell through the PTY teardown before it
          # has finished starting, and the pidfd handle is what reaches the
          # whole group, leader and background processes alike.
          ExecTeardown.terminate_child(child_pid, TEARDOWN_GRACE, group)
          LibC.close(master_fd) rescue nil
          log_session_line("session-aborted", "Session aborted before it started: user=#{Sanitize.text(username)} pid=#{child_pid}")
          return
        ensure
          # The proxy path waits for the shell without a group handle, so the
          # pidfd is only ever held across the abort path above.
          group.try(&.close)
        end

        log_session_line("session-started", "Session started: user=#{Sanitize.text(username)} pid=#{child_pid} term=#{Sanitize.text(term_type)} #{rows16}x#{cols16}")

        mark_session_started

        pty_io = IO::FileDescriptor.new(master_fd)
        # Keystrokes are a few bytes at a time: buffered writes would sit in the
        # 8 KiB buffer and the shell would never see them.
        pty_io.sync = true
        accounting = Utmp.session_start(slave_path, child_pid, username, @peer)
        begin
          proxy(channel, transport, @socket, pty_io, master_fd, child_pid)
        ensure
          Utmp.session_end(accounting)
        end
      end

      # Command execution session: pipes + exec (no PTY).
      private def handle_exec_session(
        transport : Transport::Session,
        user_info : UserInfo,
        username : String,
        setup_data : Bytes,
        closed : Proc(Bool),
      ) : Nil
        channel = DataChannel.new(transport, @socket)

        # A malformed setup, including an empty argv, is refused over the
        # protocol instead of being raised: the client is waiting for a ready.
        # The detail stays in the server log.
        argv, env = begin
          Messages.read_exec_setup(setup_data)
        rescue ex : Error
          ready = Messages.write_session_ready(false, "Malformed exec setup")
          channel.send_frame(Constants::TAG_DATA, ready) rescue nil
          log_session_line("exec-malformed-setup", "Exec rejected: malformed setup for user=#{Sanitize.text(username)}: #{Sanitize.text(ex.message || "")}")
          return
        end

        begin
          exec_result = ExecSession.spawn_with_pipes(argv, user_info, env, closed)
        rescue ex
          ready = Messages.write_session_ready(false, "Failed to start command")
          channel.send_frame(Constants::TAG_DATA, ready) rescue nil
          log_session_line("exec-spawn-failed", "Exec failed: user=#{Sanitize.text(username)} error=#{Sanitize.text(ex.message || "")}", :error)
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
          log_session_line("exec-aborted", "Exec aborted before it started: user=#{Sanitize.text(username)} pid=#{exec_result.child_pid}")
          return
        end

        log_session_line("exec-started", "Exec started: user=#{Sanitize.text(username)} pid=#{exec_result.child_pid} #{ExecSession.log_summary(argv)}")

        mark_session_started

        exec_proxy(channel, transport, @socket, exec_result)
      end

      # What stopped one of the two directions of a PTY session.
      private enum ProxyEnd
        # The shell's side is over: the PTY gave EOF or EIO, or sending failed.
        Output
        # The client's authenticated TAG_SESSION_END.
        SessionEnd
        # The client's stream stopped any other way.
        Disconnect
      end

      # The shell process of a PTY session, waited for exactly once.
      private class ShellChild
        @status : Int32?
        @reaped = false

        def initialize(@pid : Int32)
          @exited = Channel(Int32?).new(1)
          spawn do
            @exited.send(UserSession.wait(@pid))
          rescue ex
            Logger.debug("Shell wait fiber error: #{ex.message}")
            @exited.send(nil)
          end
        end

        # Waits for the shell, terminating one that does not exit within the
        # grace. Returns its raw wait status, nil when it had to be abandoned.
        def reap : Int32?
          return @status if @reaped
          @reaped = true
          @status = ExecTeardown.await_child_exit(@exited, @pid, TEARDOWN_GRACE)
        end
      end

      # Two-fiber proxy for PTY sessions. The shell's exit status goes to the
      # client as TAG_EXIT_CODE before the socket is closed, unless the client
      # disconnected.
      private def proxy(
        channel : DataChannel,
        transport : Transport::Session,
        socket : TCPSocket,
        pty_io : IO::FileDescriptor,
        master_fd : Int32,
        child_pid : Int32,
      ) : Nil
        done = Channel(ProxyEnd).new(2)
        child = ShellChild.new(child_pid)
        # Paces what goes to the client and keeps the order of its records.
        pacer = Pacer.new(
          ->(tag : UInt8, payload : Bytes) { channel.send_padded(tag, payload) },
          -> { Pacer::SERVER_LINGER },
          activates_on_submit: false,
        )
        pacer.start
        # Rekey records bypass the pacer: they are not input or output, and the
        # channel's lock orders them with everything the pacer writes. They need
        # no `pacer.touch` either; the reader consumes them before the pump sees
        # them, so they neither open the pacer's window nor depend on it. One
        # after the session's last record (the exit status) is dropped by the
        # channel: the client stops reading there, so nothing may trail it.
        rekey = server_rekey(channel, transport, socket)

        # Fiber 1: PTY -> Socket (shell output)
        pump_pty_output(pacer, pty_io, done)

        # A client that leaves while the shell is not reading is not seen by the
        # fiber below. Closing both ends stops both fibers.
        watcher = hangup_watcher(channel, socket) do
          pty_io.close rescue nil
          socket.close rescue nil
        end

        # Fiber 2: Socket -> PTY (client input)
        pump_pty_input(RecordReader.new(transport, socket, rekey), pty_io, master_fd, watcher, pacer, done)

        case done.receive
        in .output?
          finish_shell_exit(pacer, socket, pty_io, watcher, child, done)
        in .session_end?
          finish_session_end(pacer, pty_io, watcher, child, done)
        in .disconnect?
          finish_disconnect(socket, pty_io, done)
        end
        Logger.debug("Proxy loop ended")
      ensure
        pacer.try(&.close)
        rekey.try(&.wipe)
        watcher.try(&.stop)
        pty_io.try(&.close) rescue nil
        socket.try(&.close) rescue nil
        pacer.try(&.wipe)
        child.try(&.reap)
      end

      # The shell's side ended: report its status, then let the client go.
      private def finish_shell_exit(
        pacer : Pacer,
        socket : TCPSocket,
        pty_io : IO::FileDescriptor,
        watcher : HangupWatcher,
        child : ShellChild,
        done : Channel(ProxyEnd),
      ) : Nil
        pty_io.close rescue nil
        watcher.stop
        send_exit_code(pacer, child.reap)
        # Closing with the client's input still unread would reset the
        # connection and could lose the status, so let the client go first.
        socket.close_write rescue nil
        ExecTeardown.receive_within(done, TEARDOWN_GRACE)
      end

      # The client asked to end and still listens: give the shell a chance to
      # finish by itself, then hang it up and report how it went.
      private def finish_session_end(
        pacer : Pacer,
        pty_io : IO::FileDescriptor,
        watcher : HangupWatcher,
        child : ShellChild,
        done : Channel(ProxyEnd),
      ) : Nil
        drained = ExecTeardown.receive_within(done, TEARDOWN_GRACE)
        pty_io.close rescue nil
        # An output fiber still parked means the client is not reading.
        return unless drained || ExecTeardown.receive_within(done, TEARDOWN_GRACE)
        watcher.stop
        send_exit_code(pacer, child.reap)
      end

      # Nobody is left to report to. Closing both ends is what unblocks the
      # other fiber: closing the PTY stops the reader, and closing the whole
      # socket (not just its read side) is what fails a write parked inside
      # Framer.write_frame.
      private def finish_disconnect(
        socket : TCPSocket,
        pty_io : IO::FileDescriptor,
        done : Channel(ProxyEnd),
      ) : Nil
        pty_io.close rescue nil
        socket.close rescue nil
        unless ExecTeardown.receive_within(done, TEARDOWN_GRACE)
          Logger.debug("Proxy fiber did not stop within the teardown grace")
        end
      end

      # Reading the PTY raises EIO once the shell has exited, which ends this
      # like an EOF does.
      private def pump_pty_output(
        pacer : Pacer,
        pty_io : IO::FileDescriptor,
        done : Channel(ProxyEnd),
      ) : Nil
        spawn do
          buf = Bytes.new(Constants::MAX_PAYLOAD_SIZE)
          loop do
            count = pty_io.read(buf)
            break if count == 0
            break unless pacer.submit_data(buf[0, count])
          end
        rescue ex
          Logger.debug("PTY->Socket fiber error: #{ex.message}")
        ensure
          done.send(ProxyEnd::Output) rescue nil
        end
      end

      # Sends the shell's exit status, waiting a bounded time for a client that
      # is not reading.
      private def send_exit_code(pacer : Pacer, status : Int32?) : Nil
        sent = Channel(Nil).new(1)
        spawn do
          # The last record of the session: anything pending goes out first.
          report_exit_code(status, ->(tag : UInt8, payload : Bytes) { pacer.submit_control(tag, payload, final: true); nil })
          sent.send(nil)
        end
        ExecTeardown.receive_within(sent, TEARDOWN_GRACE)
      end

      # Sends the exec session's exit status, waiting a bounded time for a
      # client that is not reading. An abandoned pump can hold the channel lock
      # parked inside the transport, so the send has to wait for neither the
      # pump nor a stalled write: once the grace is up the socket is closed,
      # which is what fails a write parked inside Framer.write_frame, releases
      # the lock, and lets the connection go.
      private def send_exit_code_bounded(
        socket : TCPSocket,
        status : Int32?,
        send_locked : Proc(UInt8, Bytes, Nil)?,
      ) : Nil
        sent = Channel(Nil).new(1)
        spawn do
          report_exit_code(status, send_locked)
          sent.send(nil)
        end
        return if ExecTeardown.receive_within(sent, TEARDOWN_GRACE)
        Logger.debug("Exec exit status send timed out, closing the connection")
        socket.close rescue nil
      end

      private def pump_pty_input(
        reader : RecordReader,
        pty_io : IO::FileDescriptor,
        master_fd : Int32,
        watcher : HangupWatcher,
        pacer : Pacer,
        done : Channel(ProxyEnd),
      ) : Nil
        spawn do
          ending = ProxyEnd::Disconnect
          dst = Bytes.new(Constants::MAX_RECORD_SIZE)
          while record = reader.next(dst)
            tag, payload = record
            # Any record, chaff included, keeps the reply stream going, so that
            # an echo, no echo and the answer to chaff look alike.
            pacer.touch
            next if apply_socket_record(tag, payload, pty_io, master_fd, watcher)
            ending = ProxyEnd::SessionEnd
            break
          end
        rescue ex
          Logger.debug("Socket->PTY fiber error: #{ex.message}")
        ensure
          reader.wipe
          Age::Secure.zeroize(dst)
          done.send(ending || ProxyEnd::Disconnect) rescue nil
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
        send_locked = ->(tag : UInt8, payload : Bytes) { channel.send_exec(tag, payload) }
        send_prefaced_locked = ->(framed : Bytes) { channel.send_bulk(framed) }

        # Fiber 1: child stdout -> Socket (binary protocol stream). Signals done on EOF.
        pump_output(stdout_io, Constants::TAG_DATA, done, send_prefaced_locked, "Exec stdout->Socket")

        # Fiber 1b: child stderr -> Socket (separate channel). Signals done on EOF.
        pump_output(stderr_io, Constants::TAG_STDERR, done, send_prefaced_locked, "Exec stderr->Socket")

        # Fiber 2: Socket -> child stdin.
        # Only TAG_SESSION_END closes child stdin early. After a disconnect the
        # child must not see EOF, or a truncated upload would look complete: its
        # group is signalled first and the ensure below closes the pipe.
        # An end that is not the client's explicit session end is a disconnect,
        # and is reported so the teardown does not wait on a session nobody is
        # left to read: see `ExecTeardown.abandon_after_disconnect`.
        # The watcher covers the disconnect the pump cannot see: one that
        # happens while the child is not reading, or after the session end.
        disconnected = Channel(Nil).new(2)
        watcher = hangup_watcher(channel, socket) { disconnected.send(nil) }
        rekey = server_rekey(channel, transport, socket)
        pump_input(transport, socket, stdin_io, disconnected, watcher, rekey)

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
        rekey.try(&.wipe)
        # Closing a pump's IO is what stops one that had to be abandoned: the
        # read wakes with IO::Error, so no pump can keep using an fd number the
        # next connection may have been given.
        stdout_io.try(&.close) rescue nil
        stderr_io.try(&.close) rescue nil
        stdin_io.try(&.close) rescue nil
        exec_result.group.close
        send_exit_code_bounded(socket, status, send_locked)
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
        rekey : Rekey::Server,
      ) : Nil
        spawn do
          reader = RecordReader.new(transport, socket, rekey)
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
          reader.try(&.wipe)
          # Closing here is what gives the child EOF, so only the client's own
          # session end does it. Otherwise exec_proxy closes it after teardown.
          stdin_io.close rescue nil if clean_end
          # A pump that stopped for any reason other than the client's own
          # session end means the socket is gone: the session cannot finish on
          # its own once the child stops reading, so teardown has to be told.
          unless clean_end
            disconnected.send(nil) rescue nil
          end
        end
      end

      # The server end of the session's rekeys. A failed reply is no reason to
      # cut the session: the write fails for a socket that is closing, which the
      # session's own end handles, and nothing was switched. Only an error that
      # is not the socket's closes it, since the session cannot go on.
      private def server_rekey(channel : DataChannel, transport : Transport::Session, socket : TCPSocket) : Rekey::Server
        on_failure = ->(ex : Exception) do
          Logger.debug("Rekey reply failed: #{ex.message}")
          socket.close rescue nil unless ex.is_a?(IO::Error)
          nil
        end
        Rekey::Server.new(transport, channel, on_failure, @config.rekey_min_gap)
      end

      private def hangup_watcher(channel : DataChannel, socket : TCPSocket, &on_hangup : -> Nil) : HangupWatcher
        # The heartbeat is padded like the rest of the session, and dropped once
        # the session end has gone out, like a rekey record.
        watcher = HangupWatcher.new(socket, -> { channel.send_heartbeat }, on_hangup)
        watcher.start
        watcher
      end

      private def report_exit_code(status : Int32?, send_locked : Proc(UInt8, Bytes, Nil)?) : Nil
        return unless status

        code = UserSession.exit_code(status)
        Logger.debug("Session child exited with code #{code}")
        payload = Bytes.new(1)
        payload[0] = code.to_u8
        if sf = send_locked
          sf.call(Constants::TAG_EXIT_CODE, payload) rescue nil
        end
      end

      # Applies one client record to the PTY; false for a session end. A PTY
      # that can no longer be written (the shell has gone) drops the input but
      # keeps the socket read, so the client's departure is still seen.
      private def apply_socket_record(
        tag : UInt8,
        payload : Bytes,
        pty_io : IO::FileDescriptor,
        master_fd : Int32,
        watcher : HangupWatcher,
      ) : Bool
        # A resize for a PTY that is already gone has nothing to apply.
        resize = ->(bytes : Bytes) { handle_resize(bytes, master_fd) unless pty_io.closed? }
        watcher.writing { DataTags.dispatch(tag, payload, pty_io, resize) }
      rescue ex : IO::Error
        Logger.debug("PTY write failed: #{ex.message}")
        true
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
          when Constants::TAG_CHAFF
            # Cover traffic from a client that pads its exec session: skipped.
          else
            DataTags.warn_unknown(tag)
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
        started : Time::Instant,
        expires_at : Time::Instant

      @waiters = [] of Waiter
      @mutex = Mutex.new

      # `expiry_log` rate-limits the line written when a connection is closed
      # for missing its deadline, so a peer churning silent connections costs
      # one line per interval instead of one per connection. The listener
      # shares the throttle of its per-connection lines; a bare watchdog
      # falls back to one of its own.
      def initialize(
        @deadline : Time::Span,
        @sweep : Time::Span = SWEEP_INTERVAL,
        @expiry_log : LogThrottle = LogThrottle.new(60.seconds),
      )
      end

      # Number of connections still waiting for a session. A connection that
      # finished, or that has been swept, is no longer kept, so this stays
      # bounded by the number of connections actually in flight.
      def size : Int32
        @mutex.synchronize { @waiters.size }
      end

      # Starts watching `connection`: after `deadline` (by default the one the
      # watchdog was made with) it is closed unless a session has started or
      # `unwatch` has removed it.
      def watch(connection : Connection, socket : TCPSocket, label : String, deadline : Time::Span = @deadline) : Nil
        now = Time.instant
        @mutex.synchronize { @waiters << Waiter.new(connection, socket, label, now, now + deadline) }
      end

      # Moves the deadline of the connection on `socket` to `deadline` after it was
      # first watched: the later phase of a connection gets its own limit.
      def rearm(socket : TCPSocket, deadline : Time::Span) : Nil
        @mutex.synchronize do
          index = @waiters.index(&.socket.same?(socket))
          return unless index
          waiter = @waiters[index]
          @waiters[index] = Waiter.new(waiter.connection, waiter.socket, waiter.label, waiter.started, waiter.started + deadline)
        end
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
          if line = @expiry_log.line("preauth-deadline", "Closing connection from #{waiter.label}: no session within its deadline", forensic: true)
            Logger.warn(line)
          end
          waiter.socket.close rescue nil
        end
      end
    end
  end
end
