require "file_utils"
require "socket"
require "../support/minitest_helper"

private alias PQ = AgeSh::Crypto::PQKey
private alias HS = AgeSh::Handshake

private def wire_message(payload : Bytes) : Bytes
  io = IO::Memory.new
  AgeSh::Framer.write_message(io, payload)
  io.to_slice.dup
end

# A message of `type` and `size` bytes in total, for a length the writers refuse.
private def raw_message(type : UInt8, size : Int32) : Bytes
  message = Bytes.new(size)
  message[0] = type
  message
end

# Runs the real `Handshake.server` on one end of a socket pair and hands the
# other end to the block, which plays the client by hand. The channel carries
# the server's result or what it raised. Closing the server's end once it has
# finished lets the block observe that nothing more was sent.
private def with_server(
  host_key : AgeSh::Server::HostKey::Key,
  &block : (DuplexIO, UNIXSocket, Channel(HS::ServerResult | Exception)) ->
) : Nil
  client_side, server_side = UNIXSocket.pair
  outcomes = Channel(HS::ServerResult | Exception).new(1)
  spawn do
    outcomes.send(HS.server(DuplexIO.new(server_side, server_side), host_key))
  rescue ex
    outcomes.send(ex)
  end
  begin
    block.call(DuplexIO.new(client_side, client_side), server_side, outcomes)
  ensure
    client_side.close rescue nil
    server_side.close rescue nil
  end
end

# Runs the real `Handshake.client` on one end of a socket pair and hands the
# other end to the block, which plays the server by hand.
private def with_client(
  expected : Bytes?,
  &block : (DuplexIO, Channel(HS::ClientResult | Exception)) ->
) : Nil
  client_side, server_side = UNIXSocket.pair
  outcomes = Channel(HS::ClientResult | Exception).new(1)
  spawn do
    outcomes.send(HS.client(DuplexIO.new(client_side, client_side), expected))
  rescue ex
    outcomes.send(ex)
  end
  begin
    block.call(DuplexIO.new(server_side, server_side), outcomes)
  ensure
    client_side.close rescue nil
    server_side.close rescue nil
  end
end

# What a client sends before the host challenge, and what it learns.
private record ClientStart, ephemeral : Age::HPKE::XWingSuite::PrivateKey, ek : Bytes, nonce : Bytes, ct : Bytes, host_pk : Bytes

# Plays a client up to the point where it holds the server's HOST_KEY.
private def start_client(io : IO, ek_override : Bytes? = nil) : ClientStart
  AgeSh::Framer.write_message(io, AgeSh::Messages.write_version)
  AgeSh::Messages.read_version(AgeSh::Framer.read_message(io))
  ephemeral = PQ.expand(Random::Secure.random_bytes(32))
  ek = ek_override || ephemeral.public_key
  nonce = Random::Secure.random_bytes(AgeSh::Constants::NONCE_SIZE)
  AgeSh::Framer.write_message(io, AgeSh::Messages.write_key_exchange(ek, nonce))
  ct, host_pk = AgeSh::Messages.read_host_key(AgeSh::Framer.read_message(io))
  ClientStart.new(ephemeral, ek, nonce, ct, host_pk)
end

# The server's outcome, which must be a protocol error.
private def server_error(outcomes : Channel(HS::ServerResult | Exception)) : AgeSh::Error
  case outcome = outcomes.receive
  when AgeSh::Error
    outcome
  when Exception
    raise "expected an AgeSh::Error, got #{outcome.class}: #{outcome.message}"
  else
    raise "the server completed the handshake"
  end
end

private def client_error(outcomes : Channel(HS::ClientResult | Exception)) : AgeSh::Error
  case outcome = outcomes.receive
  when AgeSh::Error
    outcome
  when Exception
    raise "expected an AgeSh::Error, got #{outcome.class}: #{outcome.message}"
  else
    raise "the client completed the handshake"
  end
end

# Plays a server up to the point where the client has sent its challenge.
# Returns the client's key exchange values and its challenge.
private def play_server_until_challenge(io : IO, host_key : AgeSh::Server::HostKey::Key, ct_override : Bytes? = nil) : {Bytes, Bytes, Bytes, Bytes, Bytes}
  AgeSh::Messages.read_version(AgeSh::Framer.read_message(io))
  AgeSh::Framer.write_message(io, AgeSh::Messages.write_version)
  ek, nonce = AgeSh::Messages.read_key_exchange(AgeSh::Framer.read_message(io))
  _, ct = PQ.encap(ek)
  ct = ct_override || ct
  AgeSh::Framer.write_message(io, AgeSh::Messages.write_host_key(ct, host_key.public_bytes))
  enc, sealed = AgeSh::Messages.read_host_challenge(AgeSh::Framer.read_message(io))
  {ek, nonce, ct, enc, sealed}
end

describe AgeSh::Handshake do
  describe "pre-authentication frame bounds" do
    it "derives each bound from the message sizes" do
      assert_equal 2, AgeSh::Messages::VERSION_SIZE
      assert_equal 1 + 1216 + 32, AgeSh::Messages::KEY_EXCHANGE_SIZE
      assert_equal 1 + 1120 + 1216, AgeSh::Messages::HOST_KEY_SIZE
      assert_equal 1 + 1120 + 48, AgeSh::Messages::HOST_CHALLENGE_SIZE
      assert_equal 1 + 32, AgeSh::Messages::HOST_CONFIRM_SIZE
    end

    it "makes the server refuse an oversized header at each read without reading the payload" do
      version = wire_message(AgeSh::Messages.write_version)
      key_exchange = wire_message(AgeSh::Messages.write_key_exchange(
        PQ.expand(Random::Secure.random_bytes(32)).public_key,
        Random::Secure.random_bytes(AgeSh::Constants::NONCE_SIZE)))
      slots = [
        {Bytes.empty, AgeSh::Messages::VERSION_SIZE},
        {version, AgeSh::Messages::KEY_EXCHANGE_SIZE},
        {version + key_exchange, AgeSh::Messages::HOST_CHALLENGE_SIZE},
      ]
      slots.each do |prefix, bound|
        {bound + 1, bound + 4096, AgeSh::Constants::MAX_RECORD_SIZE, UInt32::MAX}.each do |length|
          input = spec_stream_with_header(prefix, length.to_u32)
          error = assert_raises(AgeSh::Error) { HS.server(DuplexIO.new(input, IO::Memory.new), spec_host_key) }
          assert_includes error.message.to_s, "Frame too large: #{length} > #{bound}"
          assert_equal prefix.size + AgeSh::Framer::FRAME_HEADER_SIZE, input.pos
        end
      end
    end

    it "makes the client refuse an oversized header at each read without reading the payload" do
      version = wire_message(AgeSh::Messages.write_version)
      slots = [
        {Bytes.empty, AgeSh::Messages::VERSION_SIZE},
        {version, AgeSh::Messages::HOST_KEY_SIZE},
      ]
      slots.each do |prefix, bound|
        {bound + 1, AgeSh::Constants::MAX_RECORD_SIZE, UInt32::MAX}.each do |length|
          input = spec_stream_with_header(prefix, length.to_u32)
          error = assert_raises(AgeSh::Error) { HS.client(DuplexIO.new(input, IO::Memory.new), nil) }
          assert_includes error.message.to_s, "Frame too large: #{length} > #{bound}"
          assert_equal prefix.size + AgeSh::Framer::FRAME_HEADER_SIZE, input.pos
        end
      end

      # The host confirmation, behind a host key the client accepts.
      with_client(nil) do |io, outcomes|
        AgeSh::Messages.read_version(AgeSh::Framer.read_message(io))
        AgeSh::Framer.write_message(io, AgeSh::Messages.write_version)
        ek, _nonce = AgeSh::Messages.read_key_exchange(AgeSh::Framer.read_message(io))
        _, ct = PQ.encap(ek)
        AgeSh::Framer.write_message(io, AgeSh::Messages.write_host_key(ct, spec_host_key.public_bytes))
        AgeSh::Messages.read_host_challenge(AgeSh::Framer.read_message(io))
        bound = AgeSh::Messages::HOST_CONFIRM_SIZE
        io.write(spec_frame_header((bound + 1).to_u32))
        io.flush
        error = client_error(outcomes)
        assert_includes error.message.to_s, "Frame too large: #{bound + 1} > #{bound}"
      end
    end

    it "accepts every message at exactly its bound" do
      host_key = spec_host_key
      with_server(host_key) do |io, _socket, outcomes|
        start = start_client(io)
        h1 = AgeSh::Crypto::Transcript.relay_binding(start.nonce, start.ek, start.ct, start.host_pk)
        enc, sealed, _proof_key, _ss_h = AgeSh::Crypto::KemWrap.seal(h1, start.host_pk, AgeSh::Crypto::KemWrap::HOST)
        challenge = AgeSh::Messages.write_host_challenge(enc, sealed)
        assert_equal AgeSh::Messages::HOST_CHALLENGE_SIZE, challenge.size
        AgeSh::Framer.write_message(io, challenge)
        confirm = AgeSh::Framer.read_message(io, AgeSh::Messages::HOST_CONFIRM_SIZE)
        assert_equal AgeSh::Messages::HOST_CONFIRM_SIZE, confirm.size
        result = outcomes.receive
        flunk "the server failed: #{result.as(Exception).message}" if result.is_a?(Exception)
      end
    end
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

  it "speaks protocol version 11 only" do
    assert_equal 11_u8, AgeSh::Constants::PROTOCOL_VERSION
  end

  it "refuses a server that announces another version" do
    [8_u8, 9_u8].each do |other|
      reply = wire_message(AgeSh::Messages.write_version(other))
      io = DuplexIO.new(IO::Memory.new(reply), IO::Memory.new)

      error = assert_raises(AgeSh::Error) { HS.client(io, nil) }
      assert_includes error.message.to_s, "Unsupported server version"
    end
  end

  it "says what a server that hangs up at the version exchange may mean" do
    io = DuplexIO.new(IO::Memory.new, IO::Memory.new)
    error = assert_raises(AgeSh::Error) { HS.client(io, nil) }
    assert_includes error.message.to_s, "may speak another protocol version"
  end

  it "refuses a client that announces another version, after naming its own and nothing else" do
    [8_u8, 9_u8].each do |other|
      greeting = wire_message(AgeSh::Messages.write_version(other))
      output = IO::Memory.new
      io = DuplexIO.new(IO::Memory.new(greeting), output)

      error = assert_raises(AgeSh::Error) { HS.server(io, spec_host_key) }
      assert_includes error.message.to_s, "Unsupported client version"
      assert_equal wire_message(AgeSh::Messages.write_version), output.to_slice
    end
  end

  it "reports the host key as an age1pq string" do
    host_key = spec_host_key
    assert_equal host_key.public_key, HS.host_key_string(host_key.public_bytes)
    assert host_key.public_key.starts_with?("age1pq1")
  end

  it "wipes a spent ephemeral key, so it cannot decapsulate again" do
    ephemeral = PQ.expand(Random::Secure.random_bytes(32))
    _, ct = PQ.encap(ephemeral.public_key)
    ephemeral.wipe
    assert_raises(AgeSh::Error) { PQ.decap(ephemeral, ct) }
  end

  describe "server side" do
    it "completes a handshake with a client that follows the protocol" do
      host_key = spec_host_key
      with_server(host_key) do |io, _socket, outcomes|
        start = start_client(io)
        ss_e = PQ.decap(start.ephemeral, start.ct)
        h1 = AgeSh::Crypto::Transcript.relay_binding(start.nonce, start.ek, start.ct, start.host_pk)
        enc, sealed, proof_key, ss_h = AgeSh::Crypto::KemWrap.seal(h1, start.host_pk, AgeSh::Crypto::KemWrap::HOST)
        AgeSh::Framer.write_message(io, AgeSh::Messages.write_host_challenge(enc, sealed))
        proof = AgeSh::Messages.read_host_confirm(AgeSh::Framer.read_message(io))
        assert_equal AgeSh::Crypto::Transcript.host_proof(proof_key, h1), proof

        h2 = AgeSh::Crypto::Transcript.session_hash(h1, enc, sealed, proof)
        result = outcomes.receive
        flunk "the server failed: #{result.as(Exception).message}" if result.is_a?(Exception)
        assert_equal h2, result.transcript

        key = AgeSh::Crypto::SessionKey.derive_hybrid(ss_e, ss_h, h2)
        client = AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Client)
        frame = client.send_frame(AgeSh::Constants::TAG_DATA, "ping".to_slice)
        tag, payload = result.transport.recv_record(frame[AgeSh::Framer::FRAME_HEADER_SIZE, frame.size - AgeSh::Framer::FRAME_HEADER_SIZE])
        assert_equal AgeSh::Constants::TAG_DATA, tag
        assert_equal "ping", String.new(payload)
      end
    end

    it "refuses a key exchange of the wrong size" do
      [65, 1 + 1216 + 31, 1 + 1216 + 33, 1 + 1216].each do |size|
        with_server(spec_host_key) do |io, _socket, outcomes|
          AgeSh::Framer.write_message(io, AgeSh::Messages.write_version)
          AgeSh::Messages.read_version(AgeSh::Framer.read_message(io))
          AgeSh::Framer.write_message(io, raw_message(AgeSh::Constants::MSG_KEY_EXCHANGE, size))
          # Above the bound the frame cap refuses it before the codec sees it.
          expected = size > AgeSh::Messages::KEY_EXCHANGE_SIZE ? "Frame too large" : "Key exchange message must be"
          assert_includes server_error(outcomes).message.to_s, expected
        end
      end
    end

    it "refuses an ephemeral key with an unreduced ML-KEM coefficient" do
      with_server(spec_host_key) do |io, _socket, outcomes|
        ek = PQ.expand(Random::Secure.random_bytes(32)).public_key
        ek[0] = 0xFF_u8
        ek[1] = 0xFF_u8
        AgeSh::Framer.write_message(io, AgeSh::Messages.write_version)
        AgeSh::Messages.read_version(AgeSh::Framer.read_message(io))
        AgeSh::Framer.write_message(io, AgeSh::Messages.write_key_exchange(ek, Random::Secure.random_bytes(32)))
        server_error(outcomes)
      end
    end

    it "refuses an ephemeral key whose X25519 half is all zero" do
      with_server(spec_host_key) do |io, _socket, outcomes|
        ek = PQ.expand(Random::Secure.random_bytes(32)).public_key
        ek[ek.size - 32, 32].fill(0_u8)
        AgeSh::Framer.write_message(io, AgeSh::Messages.write_version)
        AgeSh::Messages.read_version(AgeSh::Framer.read_message(io))
        AgeSh::Framer.write_message(io, AgeSh::Messages.write_key_exchange(ek, Random::Secure.random_bytes(32)))
        server_error(outcomes)
      end
    end

    it "refuses a host challenge of the wrong size" do
      [65, 1 + 1120 + 47, 1 + 1120 + 49, 1 + 1120].each do |size|
        with_server(spec_host_key) do |io, _socket, outcomes|
          start_client(io)
          AgeSh::Framer.write_message(io, raw_message(AgeSh::Constants::MSG_HOST_CHALLENGE, size))
          # Above the bound the frame cap refuses it before the codec sees it.
          expected = size > AgeSh::Messages::HOST_CHALLENGE_SIZE ? "Frame too large" : "Host key challenge must be"
          assert_includes server_error(outcomes).message.to_s, expected
        end
      end
    end

    it "refuses a host challenge whose encapsulation has an all-zero X25519 half" do
      with_server(spec_host_key) do |io, _socket, outcomes|
        start = start_client(io)
        h1 = AgeSh::Crypto::Transcript.relay_binding(start.nonce, start.ek, start.ct, start.host_pk)
        enc, sealed, _, _ = AgeSh::Crypto::KemWrap.seal(h1, start.host_pk, AgeSh::Crypto::KemWrap::HOST)
        enc[enc.size - 32, 32].fill(0_u8)
        AgeSh::Framer.write_message(io, AgeSh::Messages.write_host_challenge(enc, sealed))
        assert_includes server_error(outcomes).message.to_s, "could not be opened"
      end
    end

    it "refuses a challenge that does not open under the host key" do
      with_server(spec_host_key) do |io, socket, outcomes|
        start_client(io)
        AgeSh::Framer.write_message(io, AgeSh::Messages.write_host_challenge(
          Random::Secure.random_bytes(1120), Random::Secure.random_bytes(48)))
        assert_includes server_error(outcomes).message.to_s, "could not be opened"
        socket.close
        assert_raises(AgeSh::Error) { AgeSh::Framer.read_message(io) }
      end
    end

    # A relay or another handshake's challenge: sealed to the right key, over
    # the wrong H1. The server must not answer it, or it would become an oracle
    # for the host proof of another handshake.
    it "refuses a challenge sealed over the wrong H1 and sends no confirmation" do
      with_server(spec_host_key) do |io, socket, outcomes|
        start = start_client(io)
        wrong_h1 = AgeSh::Crypto::Transcript.relay_binding(
          Random::Secure.random_bytes(32), start.ek, start.ct, start.host_pk)
        enc, sealed, _, _ = AgeSh::Crypto::KemWrap.seal(wrong_h1, start.host_pk, AgeSh::Crypto::KemWrap::HOST)
        AgeSh::Framer.write_message(io, AgeSh::Messages.write_host_challenge(enc, sealed))

        assert_includes server_error(outcomes).message.to_s, "not bound to this handshake"
        socket.close
        assert_raises(AgeSh::Error) { AgeSh::Framer.read_message(io) }
      end
    end

    it "refuses a challenge sealed under the auth labels" do
      with_server(spec_host_key) do |io, _socket, outcomes|
        start = start_client(io)
        h1 = AgeSh::Crypto::Transcript.relay_binding(start.nonce, start.ek, start.ct, start.host_pk)
        enc, sealed, _, _ = AgeSh::Crypto::KemWrap.seal(h1, start.host_pk, AgeSh::Crypto::KemWrap::AUTH)
        AgeSh::Framer.write_message(io, AgeSh::Messages.write_host_challenge(enc, sealed))
        assert_includes server_error(outcomes).message.to_s, "could not be opened"
      end
    end

    it "refuses a hostile peer without leaking anything but AgeSh::Error" do
      rng = Random.new(35)
      20.times do
        with_server(spec_host_key) do |io, socket, outcomes|
          start = start_client(io)
          h1 = AgeSh::Crypto::Transcript.relay_binding(start.nonce, start.ek, start.ct, start.host_pk)
          enc, sealed, _, _ = AgeSh::Crypto::KemWrap.seal(h1, start.host_pk, AgeSh::Crypto::KemWrap::HOST)
          enc = enc.dup
          sealed = sealed.dup
          target = rng.next_bool ? enc : sealed
          target[rng.rand(target.size)] ^= (1_u8 << rng.rand(8))
          AgeSh::Framer.write_message(io, AgeSh::Messages.write_host_challenge(enc, sealed))
          server_error(outcomes)
          socket.close
        end
      end
    end
  end

  describe "client side" do
    it "refuses a host key message of the wrong size" do
      [65, 1 + 1120 + 1215, 1 + 1120 + 1217, 1 + 1120].each do |size|
        with_client(nil) do |io, outcomes|
          AgeSh::Messages.read_version(AgeSh::Framer.read_message(io))
          AgeSh::Framer.write_message(io, AgeSh::Messages.write_version)
          AgeSh::Framer.read_message(io)
          AgeSh::Framer.write_message(io, raw_message(AgeSh::Constants::MSG_HOST_KEY, size))
          # Above the bound the frame cap refuses it before the codec sees it.
          expected = size > AgeSh::Messages::HOST_KEY_SIZE ? "Frame too large" : "Host key message must be"
          assert_includes client_error(outcomes).message.to_s, expected
        end
      end
    end

    it "refuses a ciphertext whose X25519 half is all zero" do
      with_client(nil) do |io, outcomes|
        AgeSh::Messages.read_version(AgeSh::Framer.read_message(io))
        AgeSh::Framer.write_message(io, AgeSh::Messages.write_version)
        ek, _ = AgeSh::Messages.read_key_exchange(AgeSh::Framer.read_message(io))
        _, ct = PQ.encap(ek)
        ct[ct.size - 32, 32].fill(0_u8)
        AgeSh::Framer.write_message(io, AgeSh::Messages.write_host_key(ct, spec_host_key.public_bytes))
        client_error(outcomes)
      end
    end

    it "refuses a host key that is not a valid X-Wing key" do
      with_client(nil) do |io, outcomes|
        AgeSh::Messages.read_version(AgeSh::Framer.read_message(io))
        AgeSh::Framer.write_message(io, AgeSh::Messages.write_version)
        ek, _ = AgeSh::Messages.read_key_exchange(AgeSh::Framer.read_message(io))
        _, ct = PQ.encap(ek)
        host_pk = spec_host_key.public_bytes.dup
        host_pk[0] = 0xFF_u8
        host_pk[1] = 0xFF_u8
        AgeSh::Framer.write_message(io, AgeSh::Messages.write_host_key(ct, host_pk))
        client_error(outcomes)
      end
    end

    it "refuses a host key whose X25519 half is all zero" do
      with_client(nil) do |io, outcomes|
        AgeSh::Messages.read_version(AgeSh::Framer.read_message(io))
        AgeSh::Framer.write_message(io, AgeSh::Messages.write_version)
        ek, _ = AgeSh::Messages.read_key_exchange(AgeSh::Framer.read_message(io))
        _, ct = PQ.encap(ek)
        host_pk = spec_host_key.public_bytes.dup
        host_pk[host_pk.size - 32, 32].fill(0_u8)
        AgeSh::Framer.write_message(io, AgeSh::Messages.write_host_key(ct, host_pk))
        client_error(outcomes)
      end
    end

    it "refuses a confirmation of the wrong size" do
      host_key = spec_host_key
      [1, 1 + 31, 1 + 33].each do |size|
        with_client(nil) do |io, outcomes|
          play_server_until_challenge(io, host_key)
          AgeSh::Framer.write_message(io, raw_message(AgeSh::Constants::MSG_HOST_CONFIRM, size))
          # Above the bound the frame cap refuses it before the codec sees it.
          expected = size > AgeSh::Messages::HOST_CONFIRM_SIZE ? "Frame too large" : "Host key confirmation must be"
          assert_includes client_error(outcomes).message.to_s, expected
        end
      end
    end

    # An on-path attacker sees every value on the wire and can announce the
    # pinned public key, but cannot open the challenge, so the best it can do is
    # MAC with a key of its own.
    it "refuses an impostor that does not hold the host secret key" do
      host_key = spec_host_key
      with_client(host_key.public_bytes) do |io, outcomes|
        play_server_until_challenge(io, host_key)
        AgeSh::Framer.write_message(io, AgeSh::Messages.write_host_confirm(Random::Secure.random_bytes(32)))
        assert_includes client_error(outcomes).message.to_s, "Host key confirmation"
      end
    end

    it "refuses a forged host proof computed over the wrong H1" do
      host_key = spec_host_key
      with_client(host_key.public_bytes) do |io, outcomes|
        ek, nonce, ct, enc, sealed = play_server_until_challenge(io, host_key)
        h1 = AgeSh::Crypto::Transcript.relay_binding(nonce, ek, ct, host_key.public_bytes)
        plaintext, proof_key, _ = AgeSh::Crypto::KemWrap.open(
          enc, sealed, host_key.private_key, host_key.public_bytes, AgeSh::Crypto::KemWrap::HOST)
        assert_equal h1, plaintext
        # The right key, over the wrong message.
        forged = AgeSh::Crypto::Transcript.host_proof(proof_key, Random::Secure.random_bytes(32))
        AgeSh::Framer.write_message(io, AgeSh::Messages.write_host_confirm(forged))
        assert_includes client_error(outcomes).message.to_s, "Host key confirmation"
      end
    end

    it "accepts the real server's proof" do
      host_key = spec_host_key
      with_client(host_key.public_bytes) do |io, outcomes|
        ek, nonce, ct, enc, sealed = play_server_until_challenge(io, host_key)
        h1 = AgeSh::Crypto::Transcript.relay_binding(nonce, ek, ct, host_key.public_bytes)
        _, proof_key, _ = AgeSh::Crypto::KemWrap.open(
          enc, sealed, host_key.private_key, host_key.public_bytes, AgeSh::Crypto::KemWrap::HOST)
        proof = AgeSh::Crypto::Transcript.host_proof(proof_key, h1)
        AgeSh::Framer.write_message(io, AgeSh::Messages.write_host_confirm(proof))
        result = outcomes.receive
        flunk "the client failed: #{result.as(Exception).message}" if result.is_a?(Exception)
        assert result.host_key_known?
        assert_equal AgeSh::Crypto::Transcript.session_hash(h1, enc, sealed, proof), result.transcript
      end
    end

    it "names both fingerprints, never the full key, on a pin mismatch" do
      host_key = spec_host_key
      pinned = spec_host_key
      with_client(pinned.public_bytes) do |io, outcomes|
        AgeSh::Messages.read_version(AgeSh::Framer.read_message(io))
        AgeSh::Framer.write_message(io, AgeSh::Messages.write_version)
        ek, _ = AgeSh::Messages.read_key_exchange(AgeSh::Framer.read_message(io))
        _, ct = PQ.encap(ek)
        AgeSh::Framer.write_message(io, AgeSh::Messages.write_host_key(ct, host_key.public_bytes))
        message = client_error(outcomes).message.to_s
        assert_includes message, "Host key mismatch"
        assert_includes message, pinned.fingerprint
        assert_includes message, host_key.fingerprint
        refute_includes message, host_key.public_key
        refute_includes message, pinned.public_key
      end
    end

    it "does not accept a pin that differs only in the length" do
      host_key = spec_host_key
      with_client(host_key.public_bytes[0, 1215]) do |io, outcomes|
        AgeSh::Messages.read_version(AgeSh::Framer.read_message(io))
        AgeSh::Framer.write_message(io, AgeSh::Messages.write_version)
        ek, _ = AgeSh::Messages.read_key_exchange(AgeSh::Framer.read_message(io))
        _, ct = PQ.encap(ek)
        AgeSh::Framer.write_message(io, AgeSh::Messages.write_host_key(ct, host_key.public_bytes))
        assert_includes client_error(outcomes).message.to_s, "Host key mismatch"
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

  it "refuses the value when the deadline fired while the block was running" do
    io = IO::Memory.new

    error = assert_raises(AgeSh::Error) do
      AgeSh::Deadline.run(io, 20.milliseconds) { sleep 60.milliseconds; :ok }
    end

    assert_includes error.message.to_s, "did not complete within"
    assert io.closed?
  end
end
