require "../support/copy_helpers"
require "../../src/cli/copy.cr"

# A copy whose connection setup fails after the handshake must not leave the
# transport's record keys on the heap: `open_tunnel` zeroizes them as it gives
# up on the connection (issue #163, completing the key hygiene of #147). The
# transport is built inside `open_tunnel` and never handed back when the setup
# fails, so the spec watches it through the `failed_setup_transport` seam, the
# way other specs point `Logger.io` and `error_io` at a buffer.
describe "age-cp copy transport keys on a failed setup" do
  it "wipes the transport when authentication is refused after the handshake" do
    with_copy_server do |port, _client|
      # An identity the server does not authorize: the handshake completes and
      # the transport is built, but authentication is refused, so the setup
      # fails after phase 1 and open_tunnel must wipe the transport it made.
      dir = File.tempname("agesh-copy-spec-stray")
      Dir.mkdir_p(dir, 0o700)
      stray = copy_spec_identity(dir)

      captured : AgeSh::Transport::Session? = nil
      previous = AgeSh::CopyCLI.failed_setup_transport
      AgeSh::CopyCLI.failed_setup_transport = ->(session : AgeSh::Transport::Session?) do
        captured = session
        nil
      end
      begin
        assert_raises(AgeSh::Error) do
          AgeSh::CopyCLI.open_tunnel(
            "127.0.0.1", port, copy_spec_username, stray.identity, false, ["/bin/true"]
          )
        end

        session = captured
        if session
          # A wiped session refuses to seal: the keys are gone, not merely unused.
          assert_raises(AgeSh::Error) do
            session.send_frame(AgeSh::Constants::TAG_DATA, "secret".to_slice)
          end
        else
          flunk "the failed setup must leave its transport for the wipe"
        end
      ensure
        AgeSh::CopyCLI.failed_setup_transport = previous
        stray.identity.wipe
        FileUtils.rm_rf(dir) rescue nil
      end
    end
  end
end
