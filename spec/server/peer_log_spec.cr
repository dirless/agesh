require "socket"
require "../support/minitest_helper"

# Runs `block` with the log captured. The level is pinned so info lines are kept.
private def captured_log(&) : String
  io = IO::Memory.new
  previous_io, previous_level = AgeSh::Logger.io, AgeSh::Logger.level
  AgeSh::Logger.io = io
  AgeSh::Logger.level = AgeSh::Logger::INFO
  begin
    yield
  ensure
    AgeSh::Logger.io = previous_io
    AgeSh::Logger.level = previous_level
  end
  io.to_s
end

# Authenticates `username` over a socket pair and returns what the server logged.
private def auth_log(username : String, authorized : Bool, peer : String) : String
  keypair = Age.keygen
  _, secret_bytes = Age::Bech32.decode(keypair.secret_key.value.downcase)
  _, public_bytes = Age::Bech32.decode(keypair.public_key.value)
  left, right = UNIXSocket.pair
  key = Random::Secure.random_bytes(32)
  client = AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Client)
  server = AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Server)
  transcript = Random::Secure.random_bytes(AgeSh::Crypto::Transcript::DIGEST_SIZE)
  file = File.tempfile("agesh-peer-log") do |tempfile|
    tempfile.puts(authorized ? keypair.public_key.value : Age.keygen.public_key.value)
  end
  path = file.path
  resolver = Proc(String, {String, LibC::UidT}?).new { |_| {path, LibC.getuid} }

  begin
    captured_log do
      done = Channel(Nil).new(1)
      spawn do
        AgeSh::Authentication.server(server, right, transcript, resolver, peer)
      rescue AgeSh::Error
      ensure
        done.send(nil)
      end

      begin
        AgeSh::Authentication.client(
          client, left, transcript, username, keypair.public_key.value, secret_bytes, public_bytes
        )
      rescue AgeSh::Error
      end
      done.receive
    end
  ensure
    left.close
    right.close
    File.delete(path)
  end
end

describe "peer address in log lines" do
  it "names the peer on an auth attempt and success" do
    log = auth_log("alice", true, "192.0.2.7:5022")

    assert_includes log, "Auth attempt from 192.0.2.7:5022: user=alice"
    assert_includes log, "Auth success from 192.0.2.7:5022: user=alice"
  end

  it "sanitizes the peer string" do
    log = auth_log("alice", false, "192.0.2.7\n[INFO] forged")

    assert_includes log, "Auth attempt from 192.0.2.7?[INFO] forged: user=alice"
  end

  it "names the peer when a connection fails, even one that has gone away" do
    listener = TCPServer.new("127.0.0.1", 0)
    client = TCPSocket.new("127.0.0.1", listener.local_address.port)
    socket = listener.accept
    peer = socket.remote_address.to_s
    keypair = Age.keygen
    _, public_bytes = Age::Bech32.decode(keypair.public_key.value)
    _, secret_bytes = Age::Bech32.decode(keypair.secret_key.value.downcase)
    host_key = AgeSh::Server::HostKey::Key.new(keypair.public_key.value, public_bytes, secret_bytes)

    begin
      connection = AgeSh::Server::Connection.new(socket, AgeSh::Server::Config.new, host_key)
      client.close

      log = captured_log { connection.run }

      assert_includes log, "Connection error from #{peer}: "
    ensure
      socket.close rescue nil
      client.close rescue nil
      listener.close
    end
  end
end
