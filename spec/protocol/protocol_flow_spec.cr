require "socket"
require "../support/minitest_helper"

# Drives the real Handshake and Authentication entry points with both ends live
# over a socket pair, instead of replaying their messages by hand.
module ProtocolFlow
  extend self

  # One side's outcome: either the value it returned or the exception it raised.
  struct Side(T)
    getter value : T?
    getter error : Exception?

    def initialize(@value : T?, @error : Exception?)
    end
  end

  def duplex_pair : {DuplexIO, DuplexIO}
    left, right = UNIXSocket.pair
    {DuplexIO.new(left, left), DuplexIO.new(right, right)}
  end

  # Gives a test a connected pair plus the sockets underneath, and closes them
  # when the block ends, so a side that blocks on a read is always released.
  def with_pair(&block : DuplexIO, DuplexIO, UNIXSocket, UNIXSocket -> T) : T forall T
    left, right = UNIXSocket.pair
    begin
      block.call(DuplexIO.new(left, left), DuplexIO.new(right, right), left, right)
    ensure
      left.close rescue nil
      right.close rescue nil
    end
  end

  def transports : {AgeSh::Transport::Session, AgeSh::Transport::Session}
    key = Random::Secure.random_bytes(32)
    {
      AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Client),
      AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Server),
    }
  end

  # A host key in memory, so a handshake test does not write to the real home.
  def host_key : AgeSh::Server::HostKey::Key
    keypair = Age.keygen
    _, public_bytes = Age::Bech32.decode(keypair.public_key.value)
    _, secret_bytes = Age::Bech32.decode(keypair.secret_key.value.downcase)
    AgeSh::Server::HostKey::Key.new(keypair.public_key.value, public_bytes, secret_bytes)
  end

  def in_fiber(channel : Channel(Side(T)), &block : -> T) : Nil forall T
    spawn do
      channel.send(Side(T).new(block.call, nil))
    rescue ex
      channel.send(Side(T).new(nil, ex))
    end
  end

  def unwrap(side : Side(T)) : T forall T
    if error = side.error
      raise error
    end
    if value = side.value
      return value
    end
    raise "protocol side returned neither a value nor an error"
  end

  def authorized_keys_file(key : String, &block : String -> T) : T forall T
    file = File.tempfile("agesh-authorized-keys") do |tempfile|
      tempfile.puts(key)
    end
    begin
      block.call(file.path)
    ensure
      File.delete(file.path) rescue nil
    end
  end

  def fixed_resolver(path : String) : Proc(String, {String, LibC::UidT}?)
    Proc(String, {String, LibC::UidT}?).new { |_username| {path, LibC.getuid} }
  end
end

describe "protocol flow" do
  it "runs the real handshake on both sides and derives the same transcript" do
    client_io, server_io = ProtocolFlow.duplex_pair
    host_key = ProtocolFlow.host_key
    server_side = Channel(ProtocolFlow::Side(AgeSh::Handshake::ServerResult)).new(1)
    ProtocolFlow.in_fiber(server_side) { AgeSh::Handshake.server(server_io, host_key) }

    client_result = AgeSh::Handshake.client(client_io, nil)
    server_result = ProtocolFlow.unwrap(server_side.receive)

    assert_equal client_result.client_pub, server_result.client_pub
    assert_equal client_result.server_pub, server_result.server_pub
    assert_equal client_result.nonce, server_result.nonce
    assert_equal host_key.public_bytes, client_result.host_pub
    # No pin was supplied, so this is a first contact.
    refute client_result.host_key_known?

    client_transcript = AgeSh::Crypto::Transcript.digest(
      client_result.client_pub, client_result.server_pub, client_result.host_pub, client_result.nonce
    )
    server_transcript = AgeSh::Crypto::Transcript.digest(
      server_result.client_pub, server_result.server_pub, host_key.public_bytes, server_result.nonce
    )
    assert_equal client_transcript, server_transcript

    frame = client_result.transport.send_frame(AgeSh::Constants::TAG_DATA, "hello over the transport".to_slice)
    AgeSh::Framer.write_frame(client_io, frame)
    tag, payload = server_result.transport.recv_record(AgeSh::Framer.read_message(server_io))

    assert_equal AgeSh::Constants::TAG_DATA, tag
    assert_equal "hello over the transport", String.new(payload)
  end

  it "accepts a server whose host key matches the pin" do
    client_io, server_io = ProtocolFlow.duplex_pair
    host_key = ProtocolFlow.host_key
    server_side = Channel(ProtocolFlow::Side(AgeSh::Handshake::ServerResult)).new(1)
    ProtocolFlow.in_fiber(server_side) { AgeSh::Handshake.server(server_io, host_key) }

    client_result = AgeSh::Handshake.client(client_io, host_key.public_bytes)
    ProtocolFlow.unwrap(server_side.receive)

    assert client_result.host_key_known?
    assert_equal host_key.public_bytes, client_result.host_pub
  end

  it "refuses a server whose host key changed (impersonation)" do
    ProtocolFlow.with_pair do |client_io, server_io, _left, right|
      host_key = ProtocolFlow.host_key
      impostor_key = ProtocolFlow.host_key
      server_side = Channel(ProtocolFlow::Side(AgeSh::Handshake::ServerResult)).new(1)
      spawn do
        server_side.send(ProtocolFlow::Side(AgeSh::Handshake::ServerResult).new(
          AgeSh::Handshake.server(server_io, host_key), nil))
      rescue ex
        server_side.send(ProtocolFlow::Side(AgeSh::Handshake::ServerResult).new(nil, ex))
      ensure
        # The client hung up, so the server's read would block forever on an
        # open socket.
        right.close rescue nil
      end

      error = assert_raises(AgeSh::Error) do
        AgeSh::Handshake.client(client_io, impostor_key.public_bytes)
      end
      assert_includes error.message.to_s, "Host key mismatch"

      # The client hung up before challenging the host key, so release the
      # server's pending read before waiting on it.
      right.close rescue nil

      # The client never challenged the host key, so the server side cannot
      # have completed a session.
      flunk "the server must not complete the handshake" if server_side.receive.value
    end
  end

  it "refuses a server that cannot unwrap the challenge" do
    ProtocolFlow.with_pair do |client_io, server_io, _left, right|
      real_key = ProtocolFlow.host_key
      # Announces one public key but holds another secret: exactly what an
      # impostor that only knows a public key can do.
      liar = AgeSh::Server::HostKey::Key.new(
        real_key.public_key, real_key.public_bytes, ProtocolFlow.host_key.secret_bytes)
      server_side = Channel(ProtocolFlow::Side(AgeSh::Handshake::ServerResult)).new(1)
      spawn do
        server_side.send(ProtocolFlow::Side(AgeSh::Handshake::ServerResult).new(
          AgeSh::Handshake.server(server_io, liar), nil))
      rescue ex
        server_side.send(ProtocolFlow::Side(AgeSh::Handshake::ServerResult).new(nil, ex))
      ensure
        # The server gave up, so the client's read only ends with the socket.
        right.close rescue nil
      end

      assert_raises(AgeSh::Error) do
        AgeSh::Handshake.client(client_io, nil)
      end

      server_error = server_side.receive.error
      flunk "expected the server to fail the unwrap" unless server_error
      assert_includes server_error.message.to_s, "could not be unwrapped"
    end
  end

  it "authenticates a real client and server end to end" do
    keypair = Age.keygen
    _, sec_bytes = Age::Bech32.decode(keypair.secret_key.value.downcase)
    _, pub_bytes = Age::Bech32.decode(keypair.public_key.value)
    client_io, server_io = ProtocolFlow.duplex_pair
    client_transport, server_transport = ProtocolFlow.transports
    transcript = Random::Secure.random_bytes(AgeSh::Crypto::Transcript::DIGEST_SIZE)

    ProtocolFlow.authorized_keys_file(keypair.public_key.value) do |path|
      server_side = Channel(ProtocolFlow::Side(String)).new(1)
      resolver = ProtocolFlow.fixed_resolver(path)
      ProtocolFlow.in_fiber(server_side) do
        AgeSh::Authentication.server(server_transport, server_io, transcript, resolver)
      end

      AgeSh::Authentication.client(
        client_transport, client_io, transcript, "testuser", keypair.public_key.value, sec_bytes, pub_bytes
      )

      assert_equal "testuser", ProtocolFlow.unwrap(server_side.receive)
    end
  end

  it "rejects a key that is not in authorized_keys" do
    keypair = Age.keygen
    stranger = Age.keygen
    _, sec_bytes = Age::Bech32.decode(keypair.secret_key.value.downcase)
    _, pub_bytes = Age::Bech32.decode(keypair.public_key.value)
    client_io, server_io = ProtocolFlow.duplex_pair
    client_transport, server_transport = ProtocolFlow.transports
    transcript = Random::Secure.random_bytes(AgeSh::Crypto::Transcript::DIGEST_SIZE)

    ProtocolFlow.authorized_keys_file(stranger.public_key.value) do |path|
      server_side = Channel(ProtocolFlow::Side(String)).new(1)
      resolver = ProtocolFlow.fixed_resolver(path)
      ProtocolFlow.in_fiber(server_side) do
        AgeSh::Authentication.server(server_transport, server_io, transcript, resolver)
      end

      assert_raises_message(AgeSh::Error, "Auth failed") do
        AgeSh::Authentication.client(
          client_transport, client_io, transcript, "testuser", keypair.public_key.value, sec_bytes, pub_bytes
        )
      end

      server_error = server_side.receive.error
      if server_error
        assert_includes server_error.message.to_s, "Unauthorized key"
      else
        flunk "expected the server to reject the key"
      end
    end
  end

  it "denies authentication when the key resolver returns no path" do
    keypair = Age.keygen
    _, sec_bytes = Age::Bech32.decode(keypair.secret_key.value.downcase)
    _, pub_bytes = Age::Bech32.decode(keypair.public_key.value)
    client_io, server_io = ProtocolFlow.duplex_pair
    client_transport, server_transport = ProtocolFlow.transports
    transcript = Random::Secure.random_bytes(AgeSh::Crypto::Transcript::DIGEST_SIZE)

    server_side = Channel(ProtocolFlow::Side(String)).new(1)
    resolver = Proc(String, {String, LibC::UidT}?).new { |_username| nil }
    ProtocolFlow.in_fiber(server_side) do
      AgeSh::Authentication.server(server_transport, server_io, transcript, resolver)
    end

    assert_raises_message(AgeSh::Error, "Auth failed") do
      AgeSh::Authentication.client(
        client_transport, client_io, transcript, "testuser", keypair.public_key.value, sec_bytes, pub_bytes
      )
    end

    server_error = server_side.receive.error
    if server_error
      assert_includes server_error.message.to_s, "No authorized_keys path"
    else
      flunk "a nil resolver path must deny authentication"
    end
  end

  it "rejects a client whose transcript differs from the server's" do
    keypair = Age.keygen
    _, sec_bytes = Age::Bech32.decode(keypair.secret_key.value.downcase)
    _, pub_bytes = Age::Bech32.decode(keypair.public_key.value)
    left, right = UNIXSocket.pair
    client_transport, server_transport = ProtocolFlow.transports

    # The MITM regression: a relay running two handshakes ends up with two
    # different transcripts, and the client refuses to prove anything for one
    # the server did not take part in.
    host_pub = Random::Secure.random_bytes(32)
    server_transcript = AgeSh::Crypto::Transcript.digest(
      Random::Secure.random_bytes(32), Random::Secure.random_bytes(32), host_pub, Random::Secure.random_bytes(32)
    )
    client_transcript = AgeSh::Crypto::Transcript.digest(
      Random::Secure.random_bytes(32), Random::Secure.random_bytes(32), host_pub, Random::Secure.random_bytes(32)
    )
    refute_equal client_transcript, server_transcript

    begin
      server_side = Channel(ProtocolFlow::Side(String)).new(1)
      ProtocolFlow.authorized_keys_file(keypair.public_key.value) do |path|
        resolver = ProtocolFlow.fixed_resolver(path)
        ProtocolFlow.in_fiber(server_side) do
          AgeSh::Authentication.server(server_transport, DuplexIO.new(right, right), server_transcript, resolver)
        end

        assert_raises_message(AgeSh::Error, "transcript mismatch") do
          AgeSh::Authentication.client(
            client_transport, DuplexIO.new(left, left), client_transcript,
            "testuser", keypair.public_key.value, sec_bytes, pub_bytes
          )
        end
      end

      # The client never proves anything, so the server is still waiting for a
      # response: hang up to let it fail.
      left.close rescue nil
      right.close rescue nil
      server_error = server_side.receive.error
      flunk "expected the server to fail the unproven challenge" unless server_error
    ensure
      left.close rescue nil
      right.close rescue nil
    end
  end

  it "raises AgeSh::Error, not IndexError or Age::Error, for malformed challenges" do
    keypair = Age.keygen
    _, sec_bytes = Age::Bech32.decode(keypair.secret_key.value.downcase)
    _, pub_bytes = Age::Bech32.decode(keypair.public_key.value)
    transcript = Random::Secure.random_bytes(AgeSh::Crypto::Transcript::DIGEST_SIZE)
    challenge = Random::Secure.random_bytes(AgeSh::Constants::CHALLENGE_SIZE)
    ephem_pub, wrapped = AgeSh::Crypto::AuthWrap.wrap(challenge, pub_bytes, AgeSh::Constants::AUTH_WRAP_INFO)

    tampered = AgeSh::Messages.write_auth_challenge(ephem_pub, wrapped)
    tampered[tampered.size - 1] ^= 0xFF_u8
    short_wrap = AgeSh::Messages.write_auth_challenge(
      ephem_pub, AgeSh::Crypto::AuthWrap.wrap(Bytes.new(16), pub_bytes, AgeSh::Constants::AUTH_WRAP_INFO)[1]
    )

    payloads = {
      "an empty payload"                        => Bytes.new(0),
      "an unknown message type"                 => Bytes[0x99_u8, 0x00_u8],
      "a success result instead of a challenge" => AgeSh::Messages.write_auth_result(true, confirmation: Bytes.new(32)),
      "a truncated challenge"                   => Bytes[AgeSh::Constants::MSG_AUTH_CHALLENGE, 0x00_u8, 0x01_u8],
      "a wrapped payload with a bad tag"        => tampered,
      "a wrapped payload of the wrong size"     => short_wrap,
    }

    payloads.each do |label, payload|
      left, right = UNIXSocket.pair
      begin
        client_transport, server_transport = ProtocolFlow.transports
        spawn do
          AgeSh::Framer.write_frame(
            DuplexIO.new(right, right),
            server_transport.send_frame(AgeSh::Constants::TAG_DATA, payload)
          )
        end

        begin
          AgeSh::Authentication.client(
            client_transport, DuplexIO.new(left, left), transcript,
            "testuser", keypair.public_key.value, sec_bytes, pub_bytes
          )
          flunk "#{label} was accepted"
        rescue AgeSh::Error
          # Expected: every malformed challenge surfaces as AgeSh::Error.
        rescue ex
          flunk "#{label} raised #{ex.class}: #{ex.message}"
        end
      ensure
        left.close rescue nil
        right.close rescue nil
      end
    end
  end
end
