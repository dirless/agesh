require "file_utils"
require "../support/minitest_helper"

private def wire_message(payload : Bytes) : Bytes
  io = IO::Memory.new
  AgeSh::Framer.write_message(io, payload)
  io.to_slice.dup
end

private def with_temp_host_key(&block : AgeSh::Server::HostKey::Key ->) : Nil
  dir = File.tempname("agesh-handshake-spec")
  Dir.mkdir_p(dir)
  begin
    block.call(AgeSh::Server::HostKey.load_or_generate(File.join(dir, "host_key")))
  ensure
    FileUtils.rm_rf(dir)
  end
end

describe AgeSh::Handshake do
  it "derives matching transport keys on both sides" do
    client_priv, client_pub = Age::X25519.generate_keypair
    server_priv, server_pub = Age::X25519.generate_keypair

    client_shared = Age::X25519.shared_secret(client_priv, server_pub)
    server_shared = Age::X25519.shared_secret(server_priv, client_pub)
    assert_equal server_shared, client_shared

    client_key = AgeSh::Crypto::SessionKey.derive(client_shared, client_pub, server_pub)
    server_key = AgeSh::Crypto::SessionKey.derive(server_shared, client_pub, server_pub)
    assert_equal server_key, client_key
  end

  it "creates compatible transport sessions for client and server" do
    transport_key = Random::Secure.random_bytes(32)
    client = AgeSh::Transport::Session.new(transport_key, AgeSh::Transport::Role::Client)
    server = AgeSh::Transport::Session.new(transport_key, AgeSh::Transport::Role::Server)

    # Client -> Server
    record = client.send_frame(AgeSh::Constants::TAG_DATA, "hello".to_slice)
    tag, payload = server.recv_record(record[AgeSh::Framer::FRAME_HEADER_SIZE, record.size - AgeSh::Framer::FRAME_HEADER_SIZE])
    assert_equal AgeSh::Constants::TAG_DATA, tag
    assert_equal "hello", String.new(payload)

    # Server -> Client
    record = server.send_frame(AgeSh::Constants::TAG_DATA, "world".to_slice)
    tag, payload = client.recv_record(record[AgeSh::Framer::FRAME_HEADER_SIZE, record.size - AgeSh::Framer::FRAME_HEADER_SIZE])
    assert_equal AgeSh::Constants::TAG_DATA, tag
    assert_equal "world", String.new(payload)
  end

  it "binds the host material to both ephemeral keys and the host key" do
    client_pub = Random::Secure.random_bytes(AgeSh::Constants::KEY_SIZE)
    server_pub = Random::Secure.random_bytes(AgeSh::Constants::KEY_SIZE)
    host_pub = Random::Secure.random_bytes(AgeSh::Constants::KEY_SIZE)
    nonce = Random::Secure.random_bytes(AgeSh::Constants::NONCE_SIZE)

    material = AgeSh::Handshake.host_material(nonce, client_pub, server_pub, host_pub)
    assert_equal material, AgeSh::Handshake.host_material(nonce, client_pub, server_pub, host_pub)
    refute_equal material, AgeSh::Handshake.host_material(nonce, server_pub, client_pub, host_pub)
    refute_equal material, AgeSh::Handshake.host_material(Random::Secure.random_bytes(AgeSh::Constants::NONCE_SIZE), client_pub, server_pub, host_pub)
  end

  it "refuses a server that announces another version" do
    reply = wire_message(AgeSh::Messages.write_version(AgeSh::Constants::PROTOCOL_VERSION + 1_u8))
    io = DuplexIO.new(IO::Memory.new(reply), IO::Memory.new)

    error = assert_raises(AgeSh::Error) { AgeSh::Handshake.client(io, nil) }
    assert_includes error.message.to_s, "Unsupported server version"
  end

  it "refuses a client that announces another version" do
    greeting = wire_message(AgeSh::Messages.write_version(AgeSh::Constants::PROTOCOL_VERSION + 1_u8))
    io = DuplexIO.new(IO::Memory.new(greeting), IO::Memory.new)

    with_temp_host_key do |host_key|
      error = assert_raises(AgeSh::Error) { AgeSh::Handshake.server(io, host_key) }
      assert_includes error.message.to_s, "Unsupported client version"
    end
  end
end
