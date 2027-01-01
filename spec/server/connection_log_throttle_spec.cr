require "socket"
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
