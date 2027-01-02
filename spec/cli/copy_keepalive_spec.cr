require "../support/copy_helpers"
require "../../src/cli/copy.cr"

# Both copy modes — direct and tunnel — run their connection setup through
# `open_tunnel`, so dead-peer detection has to be applied there too: a
# black-holed route would otherwise hold an idle copy until TCP
# retransmission gives up, tens of minutes later.
describe "age-cp copy keepalive" do
  it "enables TCP keepalive on the socket open_tunnel returns" do
    skip copy_spec_far_end_skip_reason.to_s if copy_spec_far_end_skip_reason
    with_copy_server do |port, client|
      user = copy_spec_username
      socket, _transport = AgeSh::CopyCLI.open_tunnel(
        "127.0.0.1", port, user, client.identity, false, ["/bin/true"]
      )
      begin
        assert socket.keepalive?, "SO_KEEPALIVE is not enabled on the copy socket"
        # The tuned values are Linux's TCP_KEEPIDLE, TCP_KEEPINTVL and
        # TCP_KEEPCNT; other platforms keep the system default instead.
        {% if flag?(:linux) %}
          assert_equal AgeSh::Client::Keepalive::KEEPALIVE_IDLE, socket.tcp_keepalive_idle
          assert_equal AgeSh::Client::Keepalive::KEEPALIVE_INTERVAL, socket.tcp_keepalive_interval
          assert_equal AgeSh::Client::Keepalive::KEEPALIVE_COUNT, socket.tcp_keepalive_count
        {% end %}
      ensure
        socket.close
      end
    end
  end
end
