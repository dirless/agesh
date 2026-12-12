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

  # What a client sees, and the server's outcome, for one attempt made by hand.
  record Attempt,
    challenge_size : Int32?,
    result : {Bool, String},
    username : String?,
    error : String,
    lookups : Int32

  # Sends an auth request for `pubkey` and answers any challenge: with a real
  # proof when `secret` is given, otherwise with random bytes. `listed` is the
  # authorized_keys content; nil stands for a user that does not exist.
  def attempt(pubkey : String, listed : String?, secret : Age::Keypair? = nil) : Attempt
    left, right = UNIXSocket.pair
    client_io = DuplexIO.new(left, left)
    key = Random::Secure.random_bytes(32)
    client = client_transport(key)
    server = server_transport(key)
    transcript = Random::Secure.random_bytes(AgeSh::Crypto::Transcript::DIGEST_SIZE)
    lookups = 0

    authorized_keys_file(listed || "") do |path|
      resolver = Proc(String, {String, LibC::UidT}?).new do |_username|
        lookups += 1
        listed ? {path, LibC.getuid} : nil
      end
      done = Channel(Side(String)).new(1)
      in_fiber(done) do
        AgeSh::Authentication.server(server, DuplexIO.new(right, right), transcript, resolver)
      end

      request = AgeSh::Messages.write_auth_request("testuser", pubkey)
      AgeSh::Framer.write_frame(client_io, client.send_frame(AgeSh::Constants::TAG_DATA, request))
      _, data = client.recv_record(AgeSh::Framer.read_message(client_io))

      challenge_size = nil
      if data[0] == AgeSh::Constants::MSG_AUTH_CHALLENGE
        challenge_size = data.size
        proof = Random::Secure.random_bytes(32)
        if secret
          _, sec_bytes = Age::Bech32.decode(secret.secret_key.value.downcase)
          _, pub_bytes = Age::Bech32.decode(secret.public_key.value)
          ephemeral_pub, wrapped = AgeSh::Messages.read_auth_challenge(data)
          plaintext, wrap_secret = AgeSh::Crypto::AuthWrap.unwrap_with_shared(ephemeral_pub, wrapped, sec_bytes, pub_bytes, AgeSh::Constants::AUTH_WRAP_INFO)
          proof = AgeSh::Crypto::Transcript.proof(
            wrap_secret, plaintext[0, AgeSh::Constants::CHALLENGE_SIZE], transcript)
        end
        response = AgeSh::Messages.write_auth_response(proof)
        AgeSh::Framer.write_frame(client_io, client.send_frame(AgeSh::Constants::TAG_DATA, response))
        _, data = client.recv_record(AgeSh::Framer.read_message(client_io))
      end

      success, message, _ = AgeSh::Messages.read_auth_result(data)
      side = done.receive
      Attempt.new(challenge_size, {success, message}, side.value, side.error.try(&.message) || "", lookups)
    ensure
      left.close
      right.close
    end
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
    ephem_pub, wrapped = AgeSh::Crypto::AuthWrap.wrap(challenge, pub_bytes, AgeSh::Constants::AUTH_WRAP_INFO)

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
      ephem_pub, wrapped = AgeSh::Crypto::AuthWrap.wrap(plaintext, pub_bytes, AgeSh::Constants::AUTH_WRAP_INFO)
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

  it "shows a peer without the secret key the same thing whether or not the key is authorized" do
    key = Age.keygen.public_key.value
    other = Age.keygen.public_key.value
    listed = AuthFlow.attempt(key, key)
    unlisted = AuthFlow.attempt(key, other)
    unknown_user = AuthFlow.attempt(key, nil)

    [listed, unlisted, unknown_user].each do |seen|
      refute_nil seen.challenge_size
      assert_equal listed.challenge_size, seen.challenge_size
      assert_equal({false, "Authentication failed"}, seen.result)
      assert_nil seen.username
      # Neither the account nor its key file is consulted without a proof.
      assert_equal 0, seen.lookups
      assert_includes seen.error, "Challenge verification failed for testuser"
    end
  end

  it "refuses a proven key that is not authorized, and returns no username" do
    keypair = Age.keygen
    key = keypair.public_key.value

    unlisted = AuthFlow.attempt(key, Age.keygen.public_key.value, keypair)
    unknown_user = AuthFlow.attempt(key, nil, keypair)

    [unlisted, unknown_user].each do |seen|
      refute_nil seen.challenge_size
      assert_equal({false, "Authentication failed"}, seen.result)
      assert_nil seen.username
    end
    assert_includes unlisted.error, "Unauthorized key for testuser"
    assert_includes unknown_user.error, "No authorized_keys path for testuser"

    listed = AuthFlow.attempt(key, key, keypair)
    assert_equal({true, ""}, listed.result)
    assert_equal "testuser", listed.username
  end

  it "refuses a key it cannot wrap to without looking at authorization" do
    bad_keys = {
      "not bech32"      => "age1notakey",
      "wrong prefix"    => "ssh-ed25519 AAAA",
      "short"           => Age::Bech32.encode("age", Bytes.new(31, 7_u8)),
      "long"            => Age::Bech32.encode("age", Bytes.new(33, 7_u8)),
      "plugin hrp"      => Age::Bech32.encode("age1foo", Bytes.new(32, 7_u8)),
      "low-order point" => Age::Bech32.encode("age", Bytes.new(32)),
    }

    bad_keys.each do |name, key|
      [key, Age.keygen.public_key.value, nil].each do |listed|
        seen = AuthFlow.attempt(key, listed)

        assert_nil seen.challenge_size, name
        assert_equal({false, "Invalid public key format"}, seen.result, name)
        assert_nil seen.username, name
        assert_equal 0, seen.lookups, name
        assert_includes seen.error, "Invalid public key from testuser", name
      end
    end
  end
end
