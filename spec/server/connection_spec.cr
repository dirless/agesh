require "../support/minitest_helper"

private def resize_payload(rows : UInt32, cols : UInt32) : Bytes
  payload = Bytes.new(8)
  IO::ByteFormat::BigEndian.encode(rows, payload[0, 4])
  IO::ByteFormat::BigEndian.encode(cols, payload[4, 4])
  payload
end

private def with_pty(&)
  master_fd, _slave_path = AgeSh::PTY.allocate
  begin
    yield master_fd
  ensure
    LibC.close(master_fd)
  end
end

describe "window resize handling" do
  it "ignores a payload shorter than eight bytes" do
    with_pty do |master_fd|
      AgeSh::PTY.set_winsize(master_fd, 40_u16, 120_u16)

      assert_nil AgeSh::PTY.apply_resize_payload(master_fd, Bytes.new(7))

      winsize = AgeSh::PTY.get_winsize(master_fd)
      assert_equal 40, winsize.ws_row
      assert_equal 120, winsize.ws_col
    end
  end

  it "clamps rows and cols above UInt16::MAX instead of raising" do
    with_pty do |master_fd|
      size = AgeSh::PTY.apply_resize_payload(master_fd, resize_payload(70_000_u32, 100_000_u32))

      assert_equal({65_535_u16, 65_535_u16}, size)

      winsize = AgeSh::PTY.get_winsize(master_fd)
      assert_equal 65_535, winsize.ws_row
      assert_equal 65_535, winsize.ws_col
    end
  end

  it "applies a valid size to the PTY" do
    with_pty do |master_fd|
      size = AgeSh::PTY.apply_resize_payload(master_fd, resize_payload(43_u32, 132_u32))

      assert_equal({43_u16, 132_u16}, size)

      winsize = AgeSh::PTY.get_winsize(master_fd)
      assert_equal 43, winsize.ws_row
      assert_equal 132, winsize.ws_col
    end
  end
end

# A host key in memory, so the watchdog spec never touches ~/.age.
private def watchdog_host_key : AgeSh::Server::HostKey::Key
  spec_host_key
end

# The watchdog closes a real socket, so the pair below is a real TCP connection
# over a loopback listener.
private def with_watchdog_tcp_pair(&block : (TCPSocket, TCPSocket ->)) : Nil
  listener = TCPServer.new("127.0.0.1", 0)
  client = TCPSocket.new("127.0.0.1", listener.local_address.port)
  server = listener.accept
  begin
    block.call(server, client)
  ensure
    server.close rescue nil
    client.close rescue nil
    listener.close rescue nil
  end
end

describe AgeSh::Server::PreSessionWatchdog do
  it "closes a connection that reaches no session before its deadline" do
    with_watchdog_tcp_pair do |server_socket, _client_socket|
      connection = AgeSh::Server::Connection.new(
        server_socket, AgeSh::Server::Config.new, watchdog_host_key)
      watchdog = AgeSh::Server::PreSessionWatchdog.new(1.millisecond, 1.millisecond)

      watchdog.watch(connection, server_socket, "spec")
      assert_equal 1, watchdog.size

      sleep 5.milliseconds
      watchdog.close_expired

      assert_equal 0, watchdog.size
      assert server_socket.closed?
    end
  end

  it "does not keep a connection that stopped before its deadline" do
    with_watchdog_tcp_pair do |server_socket, _client_socket|
      connection = AgeSh::Server::Connection.new(
        server_socket, AgeSh::Server::Config.new, watchdog_host_key)
      watchdog = AgeSh::Server::PreSessionWatchdog.new(1.minute, 1.millisecond)

      watchdog.watch(connection, server_socket, "spec")
      watchdog.unwatch(connection)
      sleep 5.milliseconds
      watchdog.close_expired

      assert_equal 0, watchdog.size
      refute server_socket.closed?
    end
  end

  it "does not accumulate waiters across repeated connects and disconnects" do
    with_watchdog_tcp_pair do |server_socket, _client_socket|
      connection = AgeSh::Server::Connection.new(
        server_socket, AgeSh::Server::Config.new, watchdog_host_key)
      watchdog = AgeSh::Server::PreSessionWatchdog.new(1.millisecond, 1.millisecond)

      200.times do
        watchdog.watch(connection, server_socket, "churn")
        watchdog.unwatch(connection)
      end

      sleep 5.milliseconds
      watchdog.close_expired

      assert_equal 0, watchdog.size
      refute server_socket.closed?
    end
  end

  it "leaves a connection alone until its deadline" do
    with_watchdog_tcp_pair do |server_socket, _client_socket|
      connection = AgeSh::Server::Connection.new(
        server_socket, AgeSh::Server::Config.new, watchdog_host_key)
      watchdog = AgeSh::Server::PreSessionWatchdog.new(1.minute, 1.millisecond)

      watchdog.watch(connection, server_socket, "spec")
      watchdog.close_expired

      assert_equal 1, watchdog.size
      refute server_socket.closed?
    end
  end

  it "moves the deadline of a watched connection" do
    with_watchdog_tcp_pair do |server_socket, _client_socket|
      connection = AgeSh::Server::Connection.new(
        server_socket, AgeSh::Server::Config.new, watchdog_host_key)
      watchdog = AgeSh::Server::PreSessionWatchdog.new(1.millisecond, 1.millisecond)

      watchdog.watch(connection, server_socket, "spec")
      watchdog.rearm(server_socket, 1.minute)
      sleep 5.milliseconds
      watchdog.close_expired

      assert_equal 1, watchdog.size
      refute server_socket.closed?
    end
  end

  it "takes a deadline per connection" do
    with_watchdog_tcp_pair do |server_socket, _client_socket|
      connection = AgeSh::Server::Connection.new(
        server_socket, AgeSh::Server::Config.new, watchdog_host_key)
      watchdog = AgeSh::Server::PreSessionWatchdog.new(1.minute, 1.millisecond)

      watchdog.watch(connection, server_socket, "spec", 1.millisecond)
      sleep 5.milliseconds
      watchdog.close_expired

      assert server_socket.closed?
    end
  end
end
