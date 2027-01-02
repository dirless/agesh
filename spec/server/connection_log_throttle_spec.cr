require "socket"
require "system/user"
require "../support/minitest_helper"

# Per-connection and per-auth-attempt log lines are rate-limited like the
# listener's refusal lines, so a peer that churns connections with garbage
# costs a bounded number of lines per interval instead of one per connection.

# A clock the spec controls, so the throttle window can be reopened without
# waiting for it.
private class SpecClock
  getter now = Time.instant

  def advance(span : Time::Span) : Nil
    @now += span
  end

  def proc : Proc(Time::Instant)
    -> { @now }
  end
end

# Runs `block` with the log captured at INFO, so the info lines of a
# connection count too.
private def with_captured_log(& : IO::Memory ->) : Nil
  io = IO::Memory.new
  previous_io, previous_level = AgeSh::Logger.io, AgeSh::Logger.level
  AgeSh::Logger.io = io
  AgeSh::Logger.level = AgeSh::Logger::INFO
  begin
    yield io
  ensure
    AgeSh::Logger.io = previous_io
    AgeSh::Logger.level = previous_level
  end
end

# Connects from `source`, one loopback address.
private def connect_from(source : String, port : Int32) : Socket
  socket = Socket.tcp(Socket::Family::INET)
  socket.bind(Socket::IPAddress.new(source, 0))
  socket.connect(Socket::IPAddress.new("127.0.0.1", port))
  socket
rescue ex
  socket.try(&.close) rescue nil
  raise ex
end

# Sends a version the server does not speak and reads the answer until the
# server closes: one failed handshake, end to end.
private def wrong_version_attempt(source : String, port : Int32) : Nil
  client = connect_from(source, port)
  begin
    version = AgeSh::Messages.write_version(AgeSh::Constants::PROTOCOL_VERSION + 1_u8)
    client.write(spec_wire_frame(version))
    client.read_timeout = 2.seconds
    buf = Bytes.new(64)
    while client.read(buf) > 0
    end
  rescue IO::Error | IO::TimeoutError
  ensure
    client.close rescue nil
  end
end

# Completes the handshake, then sends an auth request whose key cannot be
# parsed: the server logs an auth attempt and refuses at once, without a
# passwd lookup and without the refusal delay.
private def invalid_key_attempt(source : String, port : Int32, host_key : AgeSh::Server::HostKey::Key) : Nil
  client = connect_from(source, port)
  begin
    result = AgeSh::Handshake.client(client, host_key.public_bytes)
    request = AgeSh::Messages.write_auth_request("alice", "not-a-valid-age-key")
    AgeSh::Framer.write_frame(client, result.transport.send_frame(AgeSh::Constants::TAG_DATA, request))
    client.read_timeout = 2.seconds
    buf = Bytes.new(256)
    while client.read(buf) > 0
    end
  rescue IO::Error | IO::TimeoutError
  ensure
    client.close rescue nil
  end
end

# Waits until the log holds `count` lines, so the assertions never race the
# connection fiber that writes the last one.
private def wait_for_lines(log : IO::Memory, count : Int32, timeout : Time::Span = 3.seconds) : Nil
  deadline = Time.instant + timeout
  loop do
    size = log.to_s.lines.size
    return if size >= count
    raise "only #{size} of #{count} expected lines logged within #{timeout}" if Time.instant >= deadline
    sleep 20.milliseconds
  end
end

# A listener over loopback with a spec clock and room for every attempt of one
# source at once, so the limits never answer a refusal line of their own.
private def with_throttled_listener(& : Int32, SpecClock, AgeSh::Server::HostKey::Key ->) : Nil
  server = TCPServer.new("127.0.0.1", 0)
  port = server.local_address.port
  clock = SpecClock.new
  host_key = spec_host_key
  config = AgeSh::Server::Config.new(max_unauthenticated_per_address: 100)
  listener = AgeSh::Server::Listener.new(server, config, host_key, nil, clock.proc)
  spawn { listener.run }
  begin
    yield port, clock, host_key
  ensure
    server.close rescue nil
  end
end

describe "per-connection log throttling" do
  it "logs one line per reason for a flood of failed handshakes, and one per window after it" do
    with_throttled_listener do |port, clock, _host_key|
      with_captured_log do |log|
        6.times { wrong_version_attempt("127.0.0.1", port) }
        wait_for_lines(log, 3)

        lines = log.to_s.lines
        assert_equal 1, lines.count(&.includes?("New connection from"))
        assert_equal 1, lines.count(&.includes?("Connection error from"))
        assert_equal 1, lines.count(&.includes?("Connection closed from"))
        assert_equal 3, lines.size

        # The next window logs again, and says how many lines it swallowed.
        clock.advance(61.seconds)
        wrong_version_attempt("127.0.0.1", port)
        wait_for_lines(log, 6)

        lines = log.to_s.lines
        assert_equal 2, lines.count(&.includes?("New connection from"))
        assert_equal 2, lines.count(&.includes?("Connection error from"))
        assert_equal 2, lines.count(&.includes?("Connection closed from"))
        assert lines.last(3).all?(&.includes?("5 similar suppressed"))
      end
    end
  end

  it "logs one auth attempt per source per interval, not one per attempt" do
    with_throttled_listener do |port, _clock, host_key|
      with_captured_log do |log|
        # Two attempts from one source share their line; the other source gets
        # its own, even though every attempt comes from a different port.
        2.times { invalid_key_attempt("127.0.0.2", port, host_key) }
        invalid_key_attempt("127.0.0.3", port, host_key)
        wait_for_lines(log, 5)

        attempts = log.to_s.lines.select(&.includes?("Auth attempt from"))
        assert_equal 2, attempts.size
        assert attempts.any?(&.includes?("Auth attempt from 127.0.0.2:"))
        assert attempts.any?(&.includes?("Auth attempt from 127.0.0.3:"))
        assert_equal 1, log.to_s.lines.count(&.includes?("Connection error from"))
      end
    end
  end
end

# The account the spec authenticates as: the real one the process runs as, so
# the session's ids match and the privilege drop is the ordinary one.
private def throttle_spec_username : String
  System::User.find_by(id: LibC.getuid.to_s).username
rescue System::User::NotFoundError
  ENV["USER"]? || "nobody"
end

# An authorized_keys file in its own private directory, standing in for
# ~/.age/authorized_keys without touching a real home directory.
private def with_spec_authorized_keys(public_key : String, & : String ->) : Nil
  dir = File.tempname("agesh-throttle-spec")
  Dir.mkdir_p(dir, 0o700)
  path = File.join(dir, "authorized_keys")
  File.write(path, "#{public_key}\n")
  File.chmod(path, 0o600)
  begin
    yield path
  ensure
    File.delete(path) rescue nil
    Dir.delete(dir) rescue nil
  end
end

# An identity file in the spec's private directory, 0600, so a spec can load a
# fresh identity for every attempt. The identity file holds the secret; its
# public key is the one the authorized_keys file must list.
private def with_spec_identity_file(& : String, String ->) : Nil
  dir = File.tempname("agesh-throttle-identity")
  Dir.mkdir_p(dir, 0o700)
  path = File.join(dir, "identity")
  secret, public = AgeSh::Crypto::PQKey.generate
  File.write(path, AgeSh::Client::Identity.file_contents(secret, public))
  File.chmod(path, 0o600)
  begin
    yield path, public
  ensure
    File.delete(path) rescue nil
    Dir.delete(dir) rescue nil
  end
end

# A server in this process that serves each accepted connection with a
# `Connection` over `error_log`, which throttles the session and auth attempt
# lines alike. No session is ever started by these attempts, so the server
# never forks a child.
private def with_setup_server(
  config : AgeSh::Server::Config,
  error_log : AgeSh::Server::LogThrottle,
  key_path : String,
  & : Int32, AgeSh::Server::HostKey::Key ->
) : Nil
  host_key = spec_host_key
  listener = TCPServer.new("127.0.0.1", 0)
  port = listener.local_address.port
  resolver = Proc(String, {String, LibC::UidT}?).new { |_name| {key_path, LibC.getuid} }
  spawn do
    while socket = listener.accept?
      spawn do
        AgeSh::Server::Connection.new(
          socket, config, host_key, resolver,
          source: "127.0.0.1", error_log: error_log, attempt_log: error_log,
        ).run
      rescue ex
        AgeSh::Logger.debug("setup spec connection error: #{ex.message}")
      end
    end
  end
  begin
    yield port, host_key
  ensure
    listener.close rescue nil
  end
end

# One authenticated attempt: handshake, authentication, then `payload` as the
# session setup. The server answers with a ready, accepted or refused, and
# closes the connection only after its log line is written, so draining to EOF
# makes the attempt end after the line is in.
#
# `identity_path` names an identity file loaded fresh for every attempt:
# Authentication.client wipes the private key of the identity it proves with,
# and a wiped key cannot answer a second challenge.
private def setup_attempt(
  port : Int32,
  host_key : AgeSh::Server::HostKey::Key,
  username : String,
  payload : Bytes,
  identity_path : String,
) : Bool
  socket = TCPSocket.new("127.0.0.1", port)
  socket.read_timeout = 5.seconds
  begin
    result = AgeSh::Handshake.client(socket, host_key.public_bytes)
    attempt_identity = AgeSh::Client::Identity.load(identity_path)
    AgeSh::Authentication.client(result.transport, socket, result.transcript, username, attempt_identity)
    AgeSh::Framer.write_frame(socket, result.transport.send_frame(AgeSh::Constants::TAG_DATA, payload))
    reader = AgeSh::RecordReader.new(result.transport, socket)
    record = reader.next(Bytes.new(AgeSh::Constants::MAX_RECORD_SIZE))
    return false unless record
    _tag, data = record
    ready, _message = AgeSh::Messages.read_session_ready(data)
    buf = Bytes.new(64)
    while socket.read(buf) > 0
    end
    ready
  rescue IO::Error | IO::TimeoutError
    false
  ensure
    socket.close rescue nil
  end
end

describe "refused-session log throttling" do
  it "logs one line per interval when an authenticated key cycles refused sessions" do
    clock = SpecClock.new
    error_log = AgeSh::Server::LogThrottle.new(60.seconds, clock: clock.proc)
    username = throttle_spec_username
    config = AgeSh::Server::Config.new(
      nologin_path: "/nonexistent/agesh-throttle-nologin",
      access: AgeSh::Server::AccessPolicy.new(deny_users: [username]),
    )

    with_spec_identity_file do |identity_path, identity_public|
      with_spec_authorized_keys(identity_public) do |key_path|
        with_captured_log do |log|
          with_setup_server(config, error_log, key_path) do |port, host_key|
            payload = AgeSh::Messages.write_exec_setup(["true"])
            3.times { refute setup_attempt(port, host_key, username, payload, identity_path) }
            wait_for_lines(log, 2)

            lines = log.to_s.lines
            assert_equal 1, lines.count(&.includes?("Session rejected from"))
            assert_equal 1, lines.count(&.includes?("Auth attempt from"))

            # The next window logs again, and says how many lines it swallowed.
            clock.advance(61.seconds)
            refute setup_attempt(port, host_key, username, payload, identity_path)
            wait_for_lines(log, 4)

            rejected = log.to_s.lines.select(&.includes?("Session rejected from"))
            assert_equal 2, rejected.size
            assert rejected.last.includes?("2 similar suppressed")
          end
        end
      end
    end
  end

  it "logs one malformed-setup line per interval for a peer cycling bad setups" do
    clock = SpecClock.new
    error_log = AgeSh::Server::LogThrottle.new(60.seconds, clock: clock.proc)
    username = throttle_spec_username
    config = AgeSh::Server::Config.new(nologin_path: "/nonexistent/agesh-throttle-nologin")

    with_spec_identity_file do |identity_path, identity_public|
      with_spec_authorized_keys(identity_public) do |key_path|
        with_captured_log do |log|
          with_setup_server(config, error_log, key_path) do |port, host_key|
            # One byte of an exec setup type and nothing else: the parse fails.
            malformed = Bytes[AgeSh::Constants::MSG_EXEC_SETUP]
            3.times { refute setup_attempt(port, host_key, username, malformed, identity_path) }
            wait_for_lines(log, 2)

            lines = log.to_s.lines
            assert_equal 1, lines.count(&.includes?("Exec rejected: malformed setup"))

            clock.advance(61.seconds)
            refute setup_attempt(port, host_key, username, malformed, identity_path)
            wait_for_lines(log, 4)

            rejected = log.to_s.lines.select(&.includes?("Exec rejected: malformed setup"))
            assert_equal 2, rejected.size
            assert rejected.last.includes?("2 similar suppressed")
          end
        end
      end
    end
  end
end

describe "post-auth policy refusal penalties" do
  # A policy-denied key holder that authenticated used to reconnect in a tight
  # loop with no penalty backoff (issue #148): the refusal now charges the
  # source the penalty an unauthenticated failure would, so its next
  # connection is refused at accept.
  it "penalizes the source of a policy-refused connection and refuses its next connection at accept" do
    username = throttle_spec_username
    config = AgeSh::Server::Config.new(
      nologin_path: "/nonexistent/agesh-throttle-nologin",
      access: AgeSh::Server::AccessPolicy.new(deny_users: [username]),
      penalize_loopback: true,
    )
    host_key = spec_host_key

    with_spec_identity_file do |identity_path, identity_public|
      with_spec_authorized_keys(identity_public) do |key_path|
        with_captured_log do |log|
          server = TCPServer.new("127.0.0.1", 0)
          port = server.local_address.port
          resolver = Proc(String, {String, LibC::UidT}?).new { |_name| {key_path, LibC.getuid} }
          listener = AgeSh::Server::Listener.new(server, config, host_key, resolver)
          spawn { listener.run }
          begin
            payload = AgeSh::Messages.write_exec_setup(["true"])
            refute setup_attempt(port, host_key, username, payload, identity_path)
            wait_for_lines(log, 2)

            lines = log.to_s.lines
            assert_equal 1, lines.count(&.includes?("Session rejected from"))
            assert lines.any?(&.includes?("Penalizing")), "the policy refusal earned no penalty"

            # The next connection from the same source is refused at accept: the
            # server closes it before any handshake can run.
            next_client = TCPSocket.new("127.0.0.1", port)
            next_client.read_timeout = 2.seconds
            refused_at_accept = begin
              next_client.read(Bytes.new(16)) == 0
            rescue IO::TimeoutError
              false
            end
            next_client.close rescue nil
            assert refused_at_accept, "the penalized source was served again"
          ensure
            server.close rescue nil
          end
        end
      end
    end
  end
end

describe "pre-authentication deadline log throttling" do
  it "logs one line per interval for connections closed at their deadline" do
    clock = SpecClock.new
    expiry_log = AgeSh::Server::LogThrottle.new(60.seconds, clock: clock.proc)
    watchdog = AgeSh::Server::PreSessionWatchdog.new(1.millisecond, 1.millisecond, expiry_log)

    listener = TCPServer.new("127.0.0.1", 0)
    port = listener.local_address.port
    client = TCPSocket.new("127.0.0.1", port)
    server_socket = listener.accept
    begin
      connection = AgeSh::Server::Connection.new(
        server_socket, AgeSh::Server::Config.new, spec_host_key)
      with_captured_log do |log|
        # Two waiters on one connection: the first close logs one line and
        # swallows the second.
        watchdog.watch(connection, server_socket, "first")
        watchdog.watch(connection, server_socket, "second")
        sleep 5.milliseconds
        watchdog.close_expired

        lines = log.to_s.lines.select(&.includes?("Closing connection"))
        assert_equal 1, lines.size

        # The next window logs again, and says how many lines it swallowed.
        clock.advance(61.seconds)
        watchdog.watch(connection, server_socket, "third")
        sleep 5.milliseconds
        watchdog.close_expired

        lines = log.to_s.lines.select(&.includes?("Closing connection"))
        assert_equal 2, lines.size
        assert lines.last.includes?("1 similar suppressed")
      end
    ensure
      server_socket.close rescue nil
      client.close rescue nil
      listener.close rescue nil
    end
  end
end
