require "socket"
require "../support/minitest_helper"

# Local helpers so this file runs on its own as well as with the whole suite.
module AuthFlow
  extend self

  # One side's outcome: either the value it returned or the exception it raised.
  struct Side(T)
    getter value : T?
    getter error : Exception?

    def initialize(@value : T?, @error : Exception?)
    end
  end

  def pair : {DuplexIO, DuplexIO}
    left, right = UNIXSocket.pair
    {DuplexIO.new(left, left), DuplexIO.new(right, right)}
  end

  def client_transport(key : Bytes) : AgeSh::Transport::Session
    AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Client)
  end

  def server_transport(key : Bytes) : AgeSh::Transport::Session
    AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Server)
  end

  def in_fiber(channel : Channel(Side(T)), &block : -> T) : Nil forall T
    spawn do
      channel.send(Side(T).new(block.call, nil))
    rescue ex
      channel.send(Side(T).new(nil, ex))
    end
  end

  def authorized_keys_file(key : String, &block : String -> T) : T forall T
    file = File.tempfile("agesh-auth-spec") do |tempfile|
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

  def index_of(haystack : Bytes, needle : Bytes) : Int32?
    return if needle.size == 0 || haystack.size < needle.size
    (0..(haystack.size - needle.size)).each do |start|
      return start if haystack[start, needle.size] == needle
    end
    nil
  end

  # The proof this project used to accept: a bare hash over public data.
  def proof_without_secret(challenge : Bytes, transcript : Bytes) : Bytes
    material = Bytes.new(challenge.size + transcript.size)
    challenge.copy_to(material[0, challenge.size])
    transcript.copy_to(material[challenge.size, transcript.size])
    Digest::SHA256.digest(material).to_slice.dup
  end
end

describe AgeSh::Authentication do
  it "never puts the challenge on the wire in the clear" do
    keypair = Age.keygen
    _, pub_bytes = Age::Bech32.decode(keypair.public_key.value)
    challenge = Random::Secure.random_bytes(AgeSh::Constants::CHALLENGE_SIZE)
    ephem_pub, wrapped = AgeSh::Crypto::AuthWrap.wrap(challenge, pub_bytes)

    message = AgeSh::Messages.write_auth_challenge(ephem_pub, wrapped)

    # Regression for the auth bypass: a challenge readable off the wire made the
    # proof a hash of public data, which anyone could answer.
    assert_nil AuthFlow.index_of(message, challenge)
    assert_equal 1 + AgeSh::Constants::KEY_SIZE + wrapped.size, message.size
  end

  it "keys the proof so it cannot be produced from public data" do
    challenge = Random::Secure.random_bytes(AgeSh::Constants::CHALLENGE_SIZE)
    transcript = Random::Secure.random_bytes(AgeSh::Crypto::Transcript::DIGEST_SIZE)
    wrap_secret = Random::Secure.random_bytes(32)

    proof = AgeSh::Crypto::Transcript.proof(wrap_secret, challenge, transcript)

    refute_equal proof, challenge
    refute_equal proof, AuthFlow.proof_without_secret(challenge, transcript)
    # Another wrap secret means another AGE secret key, and another proof.
    refute_equal proof, AgeSh::Crypto::Transcript.proof(Random::Secure.random_bytes(32), challenge, transcript)
  end

  it "authenticates a client that holds the AGE secret key" do
    keypair = Age.keygen
    _, sec_bytes = Age::Bech32.decode(keypair.secret_key.value.downcase)
    _, pub_bytes = Age::Bech32.decode(keypair.public_key.value)
    client_io, server_io = AuthFlow.pair
    key = Random::Secure.random_bytes(32)
    client_transport = AuthFlow.client_transport(key)
    server_transport = AuthFlow.server_transport(key)
    transcript = Random::Secure.random_bytes(AgeSh::Crypto::Transcript::DIGEST_SIZE)

    AuthFlow.authorized_keys_file(keypair.public_key.value) do |path|
      server_side = Channel(AuthFlow::Side(String)).new(1)
      resolver = AuthFlow.fixed_resolver(path)
      AuthFlow.in_fiber(server_side) do
        AgeSh::Authentication.server(server_transport, server_io, transcript, resolver)
      end

      AgeSh::Authentication.client(
        client_transport, client_io, transcript, "testuser", keypair.public_key.value, sec_bytes, pub_bytes
      )

      side = server_side.receive
      assert_equal "testuser", side.value
    end
  end

  it "rejects a client that does not hold the AGE secret key" do
    keypair = Age.keygen
    wrong_keypair = Age.keygen
    _, wrong_sec_bytes = Age::Bech32.decode(wrong_keypair.secret_key.value.downcase)
    _, wrong_pub_bytes = Age::Bech32.decode(wrong_keypair.public_key.value)
    left, right = UNIXSocket.pair
    client_io = DuplexIO.new(left, left)
    server_io = DuplexIO.new(right, right)
    key = Random::Secure.random_bytes(32)
    client_transport = AuthFlow.client_transport(key)
    server_transport = AuthFlow.server_transport(key)
    transcript = Random::Secure.random_bytes(AgeSh::Crypto::Transcript::DIGEST_SIZE)

    begin
      AuthFlow.authorized_keys_file(keypair.public_key.value) do |path|
        server_side = Channel(AuthFlow::Side(String)).new(1)
        resolver = AuthFlow.fixed_resolver(path)
        spawn do
          server_side.send(AuthFlow::Side(String).new(
            AgeSh::Authentication.server(server_transport, server_io, transcript, resolver), nil))
        rescue ex
          server_side.send(AuthFlow::Side(String).new(nil, ex))
        ensure
          # The client gave up, so the server's read only ends with the socket.
          right.close rescue nil
        end

        # The client claims the authorized public key but unwraps with another
        # secret key, which fails before a proof is ever sent.
        assert_raises(AgeSh::Error) do
          AgeSh::Authentication.client(
            client_transport, client_io, transcript, "testuser",
            keypair.public_key.value, wrong_sec_bytes, wrong_pub_bytes
          )
        end

        # No proof will ever arrive, so release the server's pending read
        # before waiting on it.
        right.close rescue nil

        flunk "the server must not authenticate a wrong key" if server_side.receive.value
      end
    ensure
      left.close rescue nil
      right.close rescue nil
    end
  end

  it "rejects a server that answers but cannot confirm the session keys" do
    keypair = Age.keygen
    _, sec_bytes = Age::Bech32.decode(keypair.secret_key.value.downcase)
    _, pub_bytes = Age::Bech32.decode(keypair.public_key.value)
    client_io, server_io = AuthFlow.pair
    key = Random::Secure.random_bytes(32)
    client_transport = AuthFlow.client_transport(key)
    server_transport = AuthFlow.server_transport(key)
    transcript = Random::Secure.random_bytes(AgeSh::Crypto::Transcript::DIGEST_SIZE)
    challenge = Random::Secure.random_bytes(AgeSh::Constants::CHALLENGE_SIZE)

    spawn do
      # A server that runs the challenge correctly and then sends a success
      # result with the wrong key confirmation. The fake server knows the
      # challenge, so it can even be the one that wrapped it.
      request = AgeSh::Framer.read_message(server_io)
      server_transport.recv_record(request)

      plaintext = Bytes.new(AgeSh::Constants::CHALLENGE_SIZE + AgeSh::Crypto::Transcript::DIGEST_SIZE)
      challenge.copy_to(plaintext[0, AgeSh::Constants::CHALLENGE_SIZE])
      transcript.copy_to(plaintext[AgeSh::Constants::CHALLENGE_SIZE, AgeSh::Crypto::Transcript::DIGEST_SIZE])
      ephem_pub, wrapped = AgeSh::Crypto::AuthWrap.wrap(plaintext, pub_bytes)
      challenge_msg = AgeSh::Messages.write_auth_challenge(ephem_pub, wrapped)
      AgeSh::Framer.write_frame(server_io, server_transport.send_frame(AgeSh::Constants::TAG_DATA, challenge_msg))

      response = AgeSh::Framer.read_message(server_io)
      server_transport.recv_record(response)

      wrong = AgeSh::Messages.write_auth_result(true, confirmation: Bytes.new(32))
      AgeSh::Framer.write_frame(server_io, server_transport.send_frame(AgeSh::Constants::TAG_DATA, wrong))
    end

    error = assert_raises(AgeSh::Error) do
      AgeSh::Authentication.client(
        client_transport, client_io, transcript, "testuser",
        keypair.public_key.value, sec_bytes, pub_bytes
      )
    end
    assert_includes error.message.to_s, "could not confirm"
  end
end
