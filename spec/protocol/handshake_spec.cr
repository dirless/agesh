require "file_utils"
require "socket"
require "../support/minitest_helper"

private def wire_message(payload : Bytes) : Bytes
  io = IO::Memory.new
  AgeSh::Framer.write_message(io, payload)
  io.to_slice.dup
end

private def with_temp_host_key(&block : AgeSh::Server::HostKey::Key ->) : Nil
  dir = File.tempname("agesh-handshake-spec")
  Dir.mkdir_p(dir, mode: 0o700)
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

  # A low-order point makes the age shard raise its own Age::Error. That is a
  # hostile handshake value, so the caller must see a protocol error and a clean
  # message rather than an unhandled exception.
  it "reports a low-order host key as a protocol error" do
    _, server_pub = Age::X25519.generate_keypair
    low_order = Bytes.new(AgeSh::Constants::KEY_SIZE)

    reply = IO::Memory.new
    AgeSh::Framer.write_message(reply, AgeSh::Messages.write_version)
    AgeSh::Framer.write_message(reply, AgeSh::Messages.write_host_key(server_pub, low_order))
    reply.rewind

    error = assert_raises(AgeSh::Error) do
      AgeSh::Handshake.client(DuplexIO.new(reply, IO::Memory.new), nil)
    end
    assert_includes error.message.to_s, "X25519"
  end

  # An on-path attacker sees every value on the wire and can announce the pinned
  # public key, but cannot unwrap the challenge, so the best it can do is MAC the
  # public material under a key of its own.
  it "refuses an impostor that does not hold the host secret key" do
    with_temp_host_key do |host_key|
      client_side, server_side = UNIXSocket.pair
      outcomes = Channel(AgeSh::Handshake::ClientResult | Exception).new(1)
      spawn do
        io = DuplexIO.new(client_side, client_side)
        outcomes.send(AgeSh::Handshake.client(io, host_key.public_bytes))
      rescue ex
        outcomes.send(ex)
      end

      begin
        io = DuplexIO.new(server_side, server_side)
        AgeSh::Messages.read_version(AgeSh::Framer.read_message(io))
        AgeSh::Framer.write_message(io, AgeSh::Messages.write_version)
        client_pub, nonce = AgeSh::Messages.read_key_exchange(AgeSh::Framer.read_message(io))
        _, server_pub = Age::X25519.generate_keypair
        AgeSh::Framer.write_message(io, AgeSh::Messages.write_host_key(server_pub, host_key.public_bytes))
        AgeSh::Framer.read_message(io)

        material = AgeSh::Handshake.host_material(nonce, client_pub, server_pub, host_key.public_bytes)
        guess = AgeSh::Crypto::Transcript.host_proof(Random::Secure.random_bytes(32), material)
        AgeSh::Framer.write_message(io, AgeSh::Messages.write_host_confirm(guess))

        outcome = outcomes.receive
        flunk "the client accepted an impostor" unless outcome.is_a?(AgeSh::Error)
        assert_includes outcome.message.to_s, "Host key confirmation"
      ensure
        client_side.close rescue nil
        server_side.close rescue nil
      end
    end
  end

  it "reports a low-order client key as a protocol error on the server" do
    with_temp_host_key do |host_key|
      client_side, server_side = UNIXSocket.pair
      outcomes = Channel(AgeSh::Handshake::ServerResult | Exception).new(1)
      spawn do
        outcomes.send(AgeSh::Handshake.server(DuplexIO.new(server_side, server_side), host_key))
      rescue ex
        outcomes.send(ex)
      end

      begin
        low_order = Bytes.new(AgeSh::Constants::KEY_SIZE)
        nonce = Random::Secure.random_bytes(AgeSh::Constants::NONCE_SIZE)
        io = DuplexIO.new(client_side, client_side)

        # Play the client far enough to pass the host challenge, so the failure
        # is the X25519 exchange with the low-order key that follows it.
        AgeSh::Framer.write_message(io, AgeSh::Messages.write_version)
        AgeSh::Messages.read_version(AgeSh::Framer.read_message(io))
        AgeSh::Framer.write_message(io, AgeSh::Messages.write_key_exchange(low_order, nonce))
        server_pub, host_pub = AgeSh::Messages.read_host_key(AgeSh::Framer.read_message(io))
        material = AgeSh::Handshake.host_material(nonce, low_order, server_pub, host_pub)
        wrap_ephem, wrapped = AgeSh::Crypto::AuthWrap.wrap(material, host_pub, AgeSh::Constants::HOST_WRAP_INFO)
        AgeSh::Framer.write_message(io, AgeSh::Messages.write_host_challenge(wrap_ephem, wrapped))

        case outcome = outcomes.receive
        when AgeSh::Error
          assert_includes outcome.message.to_s, "X25519"
        else
          flunk "expected an AgeSh::Error, got #{outcome.class}"
        end
      ensure
        client_side.close rescue nil
        server_side.close rescue nil
      end
    end
  end
end

describe AgeSh::Deadline do
  it "leaves the io open when the work finishes inside the span" do
    io = IO::Memory.new

    result = AgeSh::Deadline.run(io, 5.seconds) { :done }

    assert_equal :done, result
    refute io.closed?
  end

  it "closes the io and reports one clean error when the span elapses" do
    left, right = UNIXSocket.pair
    begin
      error = assert_raises(AgeSh::Error) do
        AgeSh::Deadline.run(left, 20.milliseconds) { left.gets }
      end

      assert_includes error.message.to_s, "did not complete within"
      assert left.closed?
    ensure
      left.close rescue nil
      right.close rescue nil
    end
  end

  it "cancels without closing the io" do
    io = IO::Memory.new
    deadline = AgeSh::Deadline.new(io, 20.milliseconds)

    deadline.cancel
    sleep 60.milliseconds

    refute deadline.fired?
    refute io.closed?
  end
end
