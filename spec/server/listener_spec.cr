require "../support/minitest_helper"

private def listener_host_key : AgeSh::Server::HostKey::Key
  keypair = Age.keygen
  _, public_bytes = Age::Bech32.decode(keypair.public_key.value)
  _, secret_bytes = Age::Bech32.decode(keypair.secret_key.value.downcase)
  AgeSh::Server::HostKey::Key.new(keypair.public_key.value, public_bytes, secret_bytes)
end

# Runs `listener` in a fiber; the channel receives what ended it, nil for a
# normal return.
private def run_listener(listener : AgeSh::Server::Listener) : Channel(Exception?)
  ended = Channel(Exception?).new(1)
  spawn do
    listener.run
    ended.send(nil)
  rescue ex
    ended.send(ex)
  end
  ended
end

private def assert_running(ended : Channel(Exception?)) : Nil
  select
  when ex = ended.receive
    raise "accept loop ended: #{ex.try(&.message) || "returned"}"
  when timeout(50.milliseconds)
  end
end

# A client the server is serving: it answers a malformed hello by closing, so
# EOF (or a reset) shows the connection was accepted and handled.
private def assert_served(port : Int32) : Nil
  client = TCPSocket.new("127.0.0.1", port)
  client.read_timeout = 2.seconds
  begin
    client.write(Bytes[0, 0, 0, 1, 0])
    buf = Bytes.new(256)
    while client.read(buf) > 0
    end
  rescue IO::TimeoutError
    raise "connection was never handled"
  rescue IO::Error
  ensure
    client.close rescue nil
  end
end

# Lowers the soft fd limit to zero, so every accept fails with EMFILE while the
# descriptors already open keep working.
private def without_free_fds(&)
  limit = uninitialized LibC::Rlimit
  raise "getrlimit failed" unless LibC.getrlimit(LibC::RLIMIT_NOFILE, pointerof(limit)) == 0
  none = limit
  none.rlim_cur = 0
  raise "setrlimit failed" unless LibC.setrlimit(LibC::RLIMIT_NOFILE, pointerof(none)) == 0
  begin
    yield
  ensure
    LibC.setrlimit(LibC::RLIMIT_NOFILE, pointerof(limit))
  end
end

# The kernel's timer column for the server's end of a loopback connection, from
# /proc/net/tcp; "02" is the keepalive timer.
private def server_socket_timer(server_port : Int32, client_port : Int32) : {String, Int64}?
  File.each_line("/proc/net/tcp") do |line|
    fields = line.split
    next unless fields[1].ends_with?(":%04X" % server_port) && fields[2].ends_with?(":%04X" % client_port)
    kind, ticks = fields[5].split(':')
    return {kind, ticks.to_i64(16)}
  end
  nil
end

private def with_listener(&)
  server = TCPServer.new("127.0.0.1", 0)
  config = AgeSh::Server::Config.new(max_connections: 1, max_connections_per_address: 1)
  listener = AgeSh::Server::Listener.new(server, config, listener_host_key)
  begin
    yield listener, server, server.local_address.port
  ensure
    server.close rescue nil
  end
end

describe AgeSh::Server::Listener do
  it "survives peers that reset before they are accepted" do
    with_listener do |listener, _server, port|
      3.times do
        peer = TCPSocket.new("127.0.0.1", port)
        peer.linger = 0 # close sends RST, so getpeername fails after accept
        peer.close
      end
      ended = run_listener(listener)
      assert_running(ended)

      # One slot in total: each of these needs the previous one to be released.
      3.times do
        assert_served(port)
        sleep 20.milliseconds
      end
      assert_running(ended)
    end
  end

  it "keeps accepting after running out of file descriptors" do
    with_listener do |listener, _server, port|
      client = TCPSocket.new("127.0.0.1", port)
      ended = without_free_fds do
        running = run_listener(listener)
        sleep 500.milliseconds
        assert_running(running)
        running
      end
      # Backing off, not spinning: a handful of attempts in over half a second.
      assert listener.accept_failures >= 2
      assert listener.accept_failures <= 10
      client.close
      sleep 1.second
      assert_running(ended)
      assert_served(port)
    end
  end

  it "enables keepalive on accepted sockets" do
    skip "needs /proc/net/tcp" unless File.exists?("/proc/net/tcp")

    with_listener do |listener, _server, port|
      client = TCPSocket.new("127.0.0.1", port)
      begin
        run_listener(listener)
        sleep 200.milliseconds

        kind, ticks = server_socket_timer(port, client.local_address.port) || raise "no server socket"
        assert_equal "02", kind
        # In USER_HZ (100 a second); the system default is two hours.
        assert ticks <= AgeSh::Server::Listener::KEEPALIVE_IDLE * 100, "idle time is #{ticks} ticks"
      ensure
        client.close rescue nil
      end
    end
  end

  it "ends when the listener is closed" do
    with_listener do |listener, server, _port|
      ended = run_listener(listener)
      assert_running(ended)
      server.close
      select
      when ex = ended.receive
        assert_nil ex
      when timeout(2.seconds)
        raise "accept loop did not end"
      end
    end
  end
end

# Whether the server closes a new connection at once, as it does a penalized one.
private def refused_at_accept?(port : Int32) : Bool
  client = TCPSocket.new("127.0.0.1", port)
  client.read_timeout = 300.milliseconds
  client.read(Bytes.new(1)) == 0
rescue IO::TimeoutError
  false
rescue IO::Error
  true
ensure
  client.try &.close rescue nil
end

describe "AgeSh::Server::Listener penalties" do
  def penalty_listener(config)
    server = TCPServer.new("127.0.0.1", 0)
    listener = AgeSh::Server::Listener.new(server, config, listener_host_key)
    spawn { listener.run }
    {server, server.local_address.port}
  end

  it "refuses a source after a failed handshake" do
    config = AgeSh::Server::Config.new(penalize_loopback: true, penalty_auth_failure: 10.seconds)
    server, port = penalty_listener(config)
    begin
      refused_at_accept?(port).must_equal false
      assert_served(port) # a malformed hello, so an offense
      sleep 100.milliseconds
      refused_at_accept?(port).must_equal true
    ensure
      server.close
    end
  end

  it "penalizes a connection that times out without authenticating" do
    config = AgeSh::Server::Config.new(
      penalize_loopback: true, protocol_timeout: 100.milliseconds,
      penalty_auth_failure: Time::Span.zero, penalty_timeout: 10.seconds)
    server, port = penalty_listener(config)
    begin
      idle = TCPSocket.new("127.0.0.1", port)
      sleep 400.milliseconds
      refused_at_accept?(port).must_equal true
      idle.close
    ensure
      server.close
    end
  end

  it "does not penalize loopback by default" do
    server, port = penalty_listener(AgeSh::Server::Config.new)
    begin
      assert_served(port)
      sleep 100.milliseconds
      refused_at_accept?(port).must_equal false
    ensure
      server.close
    end
  end
end
