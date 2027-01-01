require "socket"
require "../support/minitest_helper"

# Client-side dead-peer detection. A silently partitioned peer sends no FIN or
# RST, so without keepalive the session would sit idle forever: the tty stays
# raw and every keystroke goes into a dead socket until TCP retransmission
# gives up. The client probes the peer instead, so a black-holed connection
# surfaces as a socket error within tens of seconds and the existing failure
# path restores the terminal and exits non-zero.
describe AgeSh::Client::Keepalive do
  it "enables keepalive on a TCP socket" do
    server = TCPServer.new("127.0.0.1", 0)
    socket = TCPSocket.new("127.0.0.1", server.local_address.port)
    peer = nil
    begin
      peer = server.accept
      AgeSh::Client::Keepalive.apply(socket)

      assert socket.keepalive?, "SO_KEEPALIVE is not enabled"
    ensure
      socket.close
      peer.try(&.close)
      server.close
    end
  end

  it "tunes the probes to tens of seconds, not the two-hour system default" do
    server = TCPServer.new("127.0.0.1", 0)
    socket = TCPSocket.new("127.0.0.1", server.local_address.port)
    peer = nil
    begin
      peer = server.accept
      AgeSh::Client::Keepalive.apply(socket)

      # The tuned values are Linux's TCP_KEEPIDLE, TCP_KEEPINTVL and
      # TCP_KEEPCNT; other platforms keep the system default instead.
      {% if flag?(:linux) %}
        assert_equal AgeSh::Client::Keepalive::KEEPALIVE_IDLE, socket.tcp_keepalive_idle
        assert_equal AgeSh::Client::Keepalive::KEEPALIVE_INTERVAL, socket.tcp_keepalive_interval
        assert_equal AgeSh::Client::Keepalive::KEEPALIVE_COUNT, socket.tcp_keepalive_count
        # A dead peer must surface within tens of seconds: idle plus count
        # probes, and never slower than the system's two hours.
        total = AgeSh::Client::Keepalive::KEEPALIVE_IDLE +
                AgeSh::Client::Keepalive::KEEPALIVE_COUNT * AgeSh::Client::Keepalive::KEEPALIVE_INTERVAL
        assert total <= 60, "detection would take #{total}s"
      {% end %}
    ensure
      socket.close
      peer.try(&.close)
      server.close
    end
  end
end
