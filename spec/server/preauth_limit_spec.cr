require "system/user"
require "../support/minitest_helper"

private def preauth_host_key : AgeSh::Server::HostKey::Key
  spec_host_key
end

# Whether the server kept an idle client: it says nothing until the client does,
# so a read times out, while a refused client sees EOF or a reset at once.
private def held?(client : TCPSocket) : Bool
  client.read_timeout = 200.milliseconds
  client.read(Bytes.new(1)) > 0
rescue IO::TimeoutError
  true
rescue IO::Error
  false
end

# Runs the client half of the handshake and authentication as the account the
# spec runs as.
private def log_in(socket : TCPSocket, host_key : AgeSh::Server::HostKey::Key, identity : AgeSh::Client::Identity) : Nil
  socket.read_timeout = 5.seconds
  result = AgeSh::Handshake.client(socket, host_key.public_bytes)
  transcript = result.transcript
  AgeSh::Authentication.client(
    result.transport, socket, transcript, System::User.find_by(id: LibC.getuid.to_s).username, identity
  )
end

private def with_server(
  config : AgeSh::Server::Config,
  host_key : AgeSh::Server::HostKey::Key = preauth_host_key,
  key_paths : Proc(String, {String, LibC::UidT}?)? = nil,
  &
)
  server = TCPServer.new("127.0.0.1", 0)
  listener = AgeSh::Server::Listener.new(server, config, host_key, key_paths)
  spawn { listener.run }
  clients = [] of TCPSocket
  connect = -> do
    client = TCPSocket.new("127.0.0.1", server.local_address.port)
    clients << client
    client
  end
  spec_quiesced_log do
    yield connect
  ensure
    clients.each { |client| client.close rescue nil }
    server.close rescue nil
  end
end

describe "pre-authentication limits" do
  it "lets one source hold only a few unauthenticated connections by default" do
    with_server(AgeSh::Server::Config.new) do |connect|
      3.times { assert held?(connect.call) }
      refute held?(connect.call), "a fourth idle connection was kept"
    end
  end
end

# A config whose only tight limits are the ones a test names.
private def limits(total = 8, per_source = 8, unauthenticated = 1) : AgeSh::Server::Config
  AgeSh::Server::Config.new(
    max_connections: total, max_connections_per_address: per_source,
    max_unauthenticated: unauthenticated, max_unauthenticated_per_address: unauthenticated
  )
end

# A server that accepts `identity`, through an authorized_keys file of its own.
private def with_login_server(config : AgeSh::Server::Config, &)
  host_key = preauth_host_key
  # The key file lives in its own private directory, standing in for
  # ~/.age: directly in /tmp it would make /tmp the .age directory, which
  # the sticky exemption no longer covers.
  dir = File.tempname("agesh-preauth-keys")
  Dir.mkdir(dir, 0o700)
  path = File.join(dir, "authorized_keys")
  File.write(path, "")
  File.chmod(path, 0o600)
  key_paths = Proc(String, {String, LibC::UidT}?).new { |_name| {path, LibC.getuid} }
  begin
    with_server(config, host_key, key_paths) do |connect|
      # Authentication.client wipes the identity's private key once the
      # challenge has been opened, so every login proves with a fresh
      # identity whose public key is appended to the file first.
      login = -> do
        client = connect.call
        identity = spec_identity
        File.open(path, "a", &.puts(identity.public_key))
        log_in(client, host_key, identity)
        client
      end
      yield connect, login
    end
  ensure
    File.delete(path)
    Dir.delete(dir)
  end
end

describe "pre-authentication slots" do
  it "are freed by authenticating, once, and again not by disconnecting" do
    with_login_server(limits) do |connect, login|
      session = login.call
      sleep 50.milliseconds
      assert held?(connect.call), "the authenticated session still held a slot"
      refute held?(connect.call)

      # The session ending must not free a second slot: the idle one has it.
      session.close
      sleep 100.milliseconds
      refute held?(connect.call), "one connection released two slots"
    end
  end

  it "are freed by a connection that ends without authenticating" do
    with_server(limits) do |connect|
      first = connect.call
      assert held?(first)
      refute held?(connect.call)

      first.close
      sleep 100.milliseconds
      assert held?(connect.call)
    end
  end

  it "leave authenticated sessions counted against the global limit" do
    with_login_server(limits(total: 2)) do |connect, login|
      login.call
      login.call
      refute held?(connect.call)
    end
  end

  it "leave authenticated sessions counted against their source" do
    with_login_server(limits(per_source: 2)) do |connect, login|
      login.call
      login.call
      refute held?(connect.call)
    end
  end
end
