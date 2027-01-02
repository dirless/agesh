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
    # The key file lives in its own private directory, standing in for
    # ~/.age: directly in /tmp it would make /tmp the .age directory, which
    # the sticky exemption no longer covers.
    dir = File.tempname("agesh-auth-spec")
    Dir.mkdir_p(dir, 0o700)
    path = File.join(dir, "authorized_keys")
    File.write(path, "#{key}\n")
    File.chmod(path, 0o600)
    begin
      block.call(path)
    ensure
      File.delete(path) rescue nil
      Dir.delete(dir) rescue nil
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
  def attempt(pubkey : String, listed : String?, secret : AgeSh::Client::Identity? = nil) : Attempt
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
          enc, sealed = AgeSh::Messages.read_auth_challenge(data)
          plaintext, proof_key, _ = AgeSh::Crypto::KemWrap.open(
            enc, sealed, secret.private_key, secret.public_bytes, AgeSh::Crypto::KemWrap::AUTH)
          proof = AgeSh::Crypto::Transcript.auth_proof(
            proof_key, plaintext[0, AgeSh::Constants::CHALLENGE_SIZE], transcript)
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
    Age::SHA256.digest(material)
  end
end

# Seals `plaintext` to `identity` the way the server does and returns the
# AUTH_CHALLENGE message plus the proof key that checks the answer.
private def seal_challenge(identity : AgeSh::Client::Identity, plaintext : Bytes) : {Bytes, Bytes}
  enc, sealed, proof_key, _ = AgeSh::Crypto::KemWrap.seal(
    plaintext, identity.public_bytes, AgeSh::Crypto::KemWrap::AUTH)
  {AgeSh::Messages.write_auth_challenge(enc, sealed), proof_key}
end

private def challenge_plaintext(challenge : Bytes, transcript : Bytes) : Bytes
  plaintext = Bytes.new(AgeSh::Constants::CHALLENGE_SIZE + AgeSh::Crypto::Transcript::DIGEST_SIZE)
  challenge.copy_to(plaintext[0, AgeSh::Constants::CHALLENGE_SIZE])
  transcript.copy_to(plaintext[AgeSh::Constants::CHALLENGE_SIZE, AgeSh::Crypto::Transcript::DIGEST_SIZE])
  plaintext
end

# Runs the real client against a scripted server. `build` gets the client's
# identity, H2 and the server's side of the transport and returns the
# AUTH_CHALLENGE message to send. Returns the client's error and whether any
# AUTH_RESPONSE arrived afterwards.
private def run_client_against(identity : AgeSh::Client::Identity, &build : AgeSh::Client::Identity, Bytes -> Bytes) : {Exception?, Bool}
  left, right = UNIXSocket.pair
  client_io = DuplexIO.new(left, left)
  server_io = DuplexIO.new(right, right)
  key = Random::Secure.random_bytes(32)
  client_transport = AuthFlow.client_transport(key)
  server_transport = AuthFlow.server_transport(key)
  transcript = Random::Secure.random_bytes(AgeSh::Crypto::Transcript::DIGEST_SIZE)
  response_seen = Channel(Bool).new(1)

  spawn do
    AgeSh::Framer.read_message(server_io) # the request
    challenge_msg = build.call(identity, transcript)
    AgeSh::Framer.write_frame(server_io, server_transport.send_frame(AgeSh::Constants::TAG_DATA, challenge_msg))
    # The client must give up without sending a proof, so the next read ends
    # with the socket instead of a message.
    begin
      response_seen.send(!AgeSh::Framer.read_message(server_io).empty?)
    rescue
      response_seen.send(false)
    end
  end

  error = begin
    AgeSh::Authentication.client(client_transport, client_io, transcript, "testuser", identity)
    nil
  rescue ex : AgeSh::Error
    ex
  end
  # The client gave up, so the scripted server's read only ends with the socket.
  left.close rescue nil
  result = response_seen.receive
  right.close rescue nil
  {error, result}
end

# Runs the real server against a client that sends a valid request and then
# `response` instead of a proof. Returns what the server raised, if anything.
private def run_server_against(identity : AgeSh::Client::Identity, response : Bytes) : Exception?
  left, right = UNIXSocket.pair
  client_io = DuplexIO.new(left, left)
  key = Random::Secure.random_bytes(32)
  client = AuthFlow.client_transport(key)
  transcript = Random::Secure.random_bytes(AgeSh::Crypto::Transcript::DIGEST_SIZE)
  done = Channel(Exception?).new(1)
  spawn do
    AgeSh::Authentication.server(
      AuthFlow.server_transport(key), DuplexIO.new(right, right), transcript,
      AuthFlow.fixed_resolver("/nonexistent"))
    done.send(nil)
  rescue ex
    done.send(ex)
  end
  request = AgeSh::Messages.write_auth_request("testuser", identity.public_key)
  AgeSh::Framer.write_frame(client_io, client.send_frame(AgeSh::Constants::TAG_DATA, request))
  AgeSh::Framer.read_message(client_io) # the challenge
  AgeSh::Framer.write_frame(client_io, client.send_frame(AgeSh::Constants::TAG_DATA, response))
  done.receive
ensure
  left.try(&.close) rescue nil
  right.try(&.close) rescue nil
end

# Runs the real client against a server that answers correctly up to the
# challenge and then sends `result` as the auth result. Returns the client's
# outcome.
private def run_client_with_result(identity : AgeSh::Client::Identity, result : Bytes) : Exception?
  left, right = UNIXSocket.pair
  server_io = DuplexIO.new(right, right)
  key = Random::Secure.random_bytes(32)
  server = AuthFlow.server_transport(key)
  transcript = Random::Secure.random_bytes(AgeSh::Crypto::Transcript::DIGEST_SIZE)
  spawn do
    AgeSh::Framer.read_message(server_io)
    message, _ = seal_challenge(identity, challenge_plaintext(Random::Secure.random_bytes(32), transcript))
    AgeSh::Framer.write_frame(server_io, server.send_frame(AgeSh::Constants::TAG_DATA, message))
    AgeSh::Framer.read_message(server_io)
    AgeSh::Framer.write_frame(server_io, server.send_frame(AgeSh::Constants::TAG_DATA, result))
  rescue
    nil
  end
  begin
    AgeSh::Authentication.client(
      AuthFlow.client_transport(key), DuplexIO.new(left, left), transcript, "testuser", identity)
    nil
  rescue ex
    ex
  end
ensure
  left.try(&.close) rescue nil
  right.try(&.close) rescue nil
end

# Raised by the tag specs when a side never answers, so a regression fails the
# test instead of hanging the suite.
private class AuthTagNoAnswer < Exception
end

# Tags a peer must not be able to use for an authentication record.
private AUTH_WRONG_TAGS = [
  AgeSh::Constants::TAG_SESSION_END,
  AgeSh::Constants::TAG_EXIT_CODE,
  AgeSh::Constants::TAG_REKEY_REQUEST,
  0x7f_u8,
]

# Runs the real client against a scripted server that sends the challenge
# under `tag` instead of TAG_DATA. Returns the client's error, if any.
private def run_client_with_challenge_tag(identity : AgeSh::Client::Identity, tag : UInt8) : Exception?
  left, right = UNIXSocket.pair
  client_io = DuplexIO.new(left, left)
  server_io = DuplexIO.new(right, right)
  key = Random::Secure.random_bytes(32)
  client_transport = AuthFlow.client_transport(key)
  server_transport = AuthFlow.server_transport(key)
  transcript = Random::Secure.random_bytes(AgeSh::Crypto::Transcript::DIGEST_SIZE)
  spawn do
    AgeSh::Framer.read_message(server_io)
    message, _ = seal_challenge(identity, challenge_plaintext(Random::Secure.random_bytes(32), transcript))
    AgeSh::Framer.write_frame(server_io, server_transport.send_frame(tag, message))
  rescue
    nil
  end
  begin
    AgeSh::Authentication.client(client_transport, client_io, transcript, "testuser", identity)
    nil
  rescue ex
    ex
  end
ensure
  left.try(&.close) rescue nil
  right.try(&.close) rescue nil
end

# Runs the real client against a scripted server that answers correctly up to
# the challenge and then sends the result under `tag` instead of TAG_DATA.
# Returns the client's error, if any.
private def run_client_with_result_tag(identity : AgeSh::Client::Identity, tag : UInt8) : Exception?
  left, right = UNIXSocket.pair
  server_io = DuplexIO.new(right, right)
  key = Random::Secure.random_bytes(32)
  server = AuthFlow.server_transport(key)
  transcript = Random::Secure.random_bytes(AgeSh::Crypto::Transcript::DIGEST_SIZE)
  spawn do
    AgeSh::Framer.read_message(server_io)
    message, _ = seal_challenge(identity, challenge_plaintext(Random::Secure.random_bytes(32), transcript))
    AgeSh::Framer.write_frame(server_io, server.send_frame(AgeSh::Constants::TAG_DATA, message))
    AgeSh::Framer.read_message(server_io)
    result = AgeSh::Messages.write_auth_result(true, confirmation: Random::Secure.random_bytes(32))
    AgeSh::Framer.write_frame(server_io, server.send_frame(tag, result))
  rescue
    nil
  end
  begin
    AgeSh::Authentication.client(
      AuthFlow.client_transport(key), DuplexIO.new(left, left), transcript, "testuser", identity)
    nil
  rescue ex
    ex
  end
ensure
  left.try(&.close) rescue nil
  right.try(&.close) rescue nil
end

# Runs the real server against a client that sends its request under `tag`
# instead of TAG_DATA. Returns what the server raised, if anything.
private def run_server_with_request_tag(identity : AgeSh::Client::Identity, tag : UInt8) : Exception?
  left, right = UNIXSocket.pair
  client_io = DuplexIO.new(left, left)
  key = Random::Secure.random_bytes(32)
  client = AuthFlow.client_transport(key)
  transcript = Random::Secure.random_bytes(AgeSh::Crypto::Transcript::DIGEST_SIZE)
  done = Channel(Exception?).new(1)
  spawn do
    AgeSh::Authentication.server(
      AuthFlow.server_transport(key), DuplexIO.new(right, right), transcript,
      AuthFlow.fixed_resolver("/nonexistent"))
    done.send(nil)
  rescue ex
    done.send(ex)
  end
  request = AgeSh::Messages.write_auth_request("testuser", identity.public_key)
  AgeSh::Framer.write_frame(client_io, client.send_frame(tag, request))
  select
  when error = done.receive
    error
  when timeout(5.seconds)
    raise AuthTagNoAnswer.new("the server never answered the request")
  end
ensure
  left.try(&.close) rescue nil
  right.try(&.close) rescue nil
end

# Runs the real server against a client that answers the challenge under `tag`
# instead of TAG_DATA. Returns what the server raised, if anything.
private def run_server_with_response_tag(identity : AgeSh::Client::Identity, tag : UInt8) : Exception?
  left, right = UNIXSocket.pair
  client_io = DuplexIO.new(left, left)
  key = Random::Secure.random_bytes(32)
  client = AuthFlow.client_transport(key)
  server = AuthFlow.server_transport(key)
  transcript = Random::Secure.random_bytes(AgeSh::Crypto::Transcript::DIGEST_SIZE)
  done = Channel(Exception?).new(1)
  spawn do
    AgeSh::Authentication.server(
      server, DuplexIO.new(right, right), transcript,
      AuthFlow.fixed_resolver("/nonexistent"))
    done.send(nil)
  rescue ex
    done.send(ex)
  end
  request = AgeSh::Messages.write_auth_request("testuser", identity.public_key)
  AgeSh::Framer.write_frame(client_io, client.send_frame(AgeSh::Constants::TAG_DATA, request))
  AgeSh::Framer.read_message(client_io) # the challenge
  response = AgeSh::Messages.write_auth_response(Random::Secure.random_bytes(32))
  AgeSh::Framer.write_frame(client_io, client.send_frame(tag, response))
  select
  when error = done.receive
    error
  when timeout(5.seconds)
    raise AuthTagNoAnswer.new("the server never answered the response")
  end
ensure
  left.try(&.close) rescue nil
  right.try(&.close) rescue nil
end

describe AgeSh::Authentication do
  it "refuses an auth response of the wrong size or type with AgeSh::Error" do
    identity = spec_identity
    proof = Random::Secure.random_bytes(32)
    wrong_type = AgeSh::Messages.write_auth_response(proof)
    wrong_type[0] = AgeSh::Constants::MSG_AUTH_RESULT
    [Bytes.new(1, AgeSh::Constants::MSG_AUTH_RESPONSE), AgeSh::Messages.write_auth_response(proof)[0, 32],
     AgeSh::Messages.write_auth_response(proof) + Bytes.new(1), wrong_type].each do |response|
      assert_instance_of AgeSh::Error, run_server_against(identity, response)
    end
  end

  it "raises when the peer disconnects during the response phase" do
    identity = spec_identity
    left, right = UNIXSocket.pair
    client_io = DuplexIO.new(left, left)
    key = Random::Secure.random_bytes(32)
    client = AuthFlow.client_transport(key)
    transcript = Random::Secure.random_bytes(AgeSh::Crypto::Transcript::DIGEST_SIZE)
    done = Channel(Exception?).new(1)
    spawn do
      AgeSh::Authentication.server(
        AuthFlow.server_transport(key), DuplexIO.new(right, right), transcript,
        AuthFlow.fixed_resolver("/nonexistent"))
      done.send(nil)
    rescue ex
      done.send(ex)
    end
    request = AgeSh::Messages.write_auth_request("testuser", identity.public_key)
    AgeSh::Framer.write_frame(client_io, client.send_frame(AgeSh::Constants::TAG_DATA, request))
    AgeSh::Framer.read_message(client_io) # the challenge
    left.close
    error = done.receive
    assert_instance_of AgeSh::Error, error
    assert_match(/Unexpected EOF/, error.try(&.message) || "")
  ensure
    left.try(&.close) rescue nil
    right.try(&.close) rescue nil
  end

  it "raises when the peer disconnects during the challenge send" do
    identity = spec_identity
    left, right = UNIXSocket.pair
    client_io = DuplexIO.new(left, left)
    key = Random::Secure.random_bytes(32)
    client = AuthFlow.client_transport(key)
    transcript = Random::Secure.random_bytes(AgeSh::Crypto::Transcript::DIGEST_SIZE)
    done = Channel(Exception?).new(1)
    spawn do
      AgeSh::Authentication.server(
        AuthFlow.server_transport(key), DuplexIO.new(right, right), transcript,
        AuthFlow.fixed_resolver("/nonexistent"))
      done.send(nil)
    rescue ex
      done.send(ex)
    end
    request = AgeSh::Messages.write_auth_request("testuser", identity.public_key)
    AgeSh::Framer.write_frame(client_io, client.send_frame(AgeSh::Constants::TAG_DATA, request))
    # The peer leaves before the challenge goes out, so the server's write of
    # the challenge fails. The failure must surface, not hang: the challenge,
    # its plaintext and the proof key are wiped on the way out too (#164).
    left.close
    error = done.receive
    assert_instance_of IO::Error, error
  ensure
    left.try(&.close) rescue nil
    right.try(&.close) rescue nil
  end

  it "refuses an auth result of the wrong size or type with AgeSh::Error" do
    identity = spec_identity
    confirmation = Random::Secure.random_bytes(32)
    ok = AgeSh::Messages.write_auth_result(true, confirmation: confirmation)
    wrong_type = ok.dup
    wrong_type[0] = AgeSh::Constants::MSG_AUTH_RESPONSE
    [Bytes.new(1, AgeSh::Constants::MSG_AUTH_RESULT), ok[0, 33], ok + Bytes.new(1), wrong_type,
     Bytes.new(2 + 300, 0x41_u8).tap { |b| b[0] = AgeSh::Constants::MSG_AUTH_RESULT; b[1] = 1_u8 }].each do |result|
      assert_instance_of AgeSh::Error, run_client_with_result(identity, result)
    end
  end

  it "never puts the challenge on the wire in the clear" do
    identity = spec_identity
    challenge = Random::Secure.random_bytes(AgeSh::Constants::CHALLENGE_SIZE)
    transcript = Random::Secure.random_bytes(32)
    message, _ = seal_challenge(identity, challenge_plaintext(challenge, transcript))

    # Regression for the auth bypass: a challenge readable off the wire made the
    # proof a hash of public data, which anyone could answer.
    assert_nil AuthFlow.index_of(message, challenge)
    assert_equal AgeSh::Messages::AUTH_CHALLENGE_SIZE, message.size
  end

  it "keys the proof so it cannot be produced from public data" do
    challenge = Random::Secure.random_bytes(AgeSh::Constants::CHALLENGE_SIZE)
    transcript = Random::Secure.random_bytes(AgeSh::Crypto::Transcript::DIGEST_SIZE)
    proof_key = Random::Secure.random_bytes(32)

    proof = AgeSh::Crypto::Transcript.auth_proof(proof_key, challenge, transcript)

    refute_equal proof, challenge
    refute_equal proof, AuthFlow.proof_without_secret(challenge, transcript)
    # Another proof key means another identity key, and another proof.
    refute_equal proof, AgeSh::Crypto::Transcript.auth_proof(Random::Secure.random_bytes(32), challenge, transcript)
  end

  it "authenticates a client that holds the AGE secret key" do
    identity = spec_identity
    client_io, server_io = AuthFlow.pair
    key = Random::Secure.random_bytes(32)
    client_transport = AuthFlow.client_transport(key)
    server_transport = AuthFlow.server_transport(key)
    transcript = Random::Secure.random_bytes(AgeSh::Crypto::Transcript::DIGEST_SIZE)

    AuthFlow.authorized_keys_file(identity.public_key) do |path|
      server_side = Channel(AuthFlow::Side(String)).new(1)
      resolver = AuthFlow.fixed_resolver(path)
      AuthFlow.in_fiber(server_side) do
        AgeSh::Authentication.server(server_transport, server_io, transcript, resolver)
      end

      AgeSh::Authentication.client(client_transport, client_io, transcript, "testuser", identity)

      side = server_side.receive
      assert_equal "testuser", side.value
    end
  end

  it "ratchets both directions as soon as the key confirmation succeeds" do
    identity = spec_identity
    client_io, server_io = AuthFlow.pair
    key = Random::Secure.random_bytes(32)
    client_transport = AuthFlow.client_transport(key)
    server_transport = AuthFlow.server_transport(key)
    transcript = Random::Secure.random_bytes(AgeSh::Crypto::Transcript::DIGEST_SIZE)

    AuthFlow.authorized_keys_file(identity.public_key) do |path|
      server_side = Channel(AuthFlow::Side(String)).new(1)
      resolver = AuthFlow.fixed_resolver(path)
      AuthFlow.in_fiber(server_side) do
        AgeSh::Authentication.server(server_transport, server_io, transcript, resolver)
      end

      AgeSh::Authentication.client(client_transport, client_io, transcript, "testuser", identity)

      side = server_side.receive
      assert_equal "testuser", side.value
    end

    # The confirmation keys are wiped on both ends, and the record keys have
    # moved forward by the same step on both.
    [client_transport, server_transport].each do |transport|
      assert_raises_message(AgeSh::Error, /Confirmation key/) { transport.send.mac("x".to_slice) }
      assert_raises_message(AgeSh::Error, /Confirmation key/) { transport.recv.mac("x".to_slice) }
    end

    # The records after the ratchet go through in step on both ends...
    AgeSh::Framer.write_frame(client_io, client_transport.send_frame(AgeSh::Constants::TAG_DATA, "after the ratchet".to_slice))
    record = AgeSh::Framer.read_message(server_io)
    tag, payload = server_transport.recv_record(record)
    assert_equal AgeSh::Constants::TAG_DATA, tag
    assert_equal "after the ratchet", String.new(payload)

    # ...which a transport still holding the pre-authentication keys, as a leak
    # of the authentication records would give, cannot open.
    stale = AuthFlow.server_transport(key)
    assert_raises(AgeSh::Error) { stale.recv_record(record) }
  end

  it "leaves the keys un-ratcheted when authentication is refused" do
    identity = spec_identity
    client_io, server_io = AuthFlow.pair
    key = Random::Secure.random_bytes(32)
    client_transport = AuthFlow.client_transport(key)
    server_transport = AuthFlow.server_transport(key)
    transcript = Random::Secure.random_bytes(AgeSh::Crypto::Transcript::DIGEST_SIZE)

    server_side = Channel(AuthFlow::Side(String)).new(1)
    resolver = Proc(String, {String, LibC::UidT}?).new { |_username| nil }
    AuthFlow.in_fiber(server_side) do
      AgeSh::Authentication.server(server_transport, server_io, transcript, resolver)
    end

    assert_raises_message(AgeSh::Error, "Auth failed") do
      AgeSh::Authentication.client(client_transport, client_io, transcript, "testuser", identity)
    end
    assert_nil server_side.receive.value

    # The refusal went out under the initial keys and no ratchet fired, so both
    # ends still seal and open with them.
    AgeSh::Framer.write_frame(client_io, client_transport.send_frame(AgeSh::Constants::TAG_DATA, "refused".to_slice))
    tag, payload = server_transport.recv_record(AgeSh::Framer.read_message(server_io))
    assert_equal AgeSh::Constants::TAG_DATA, tag
    assert_equal "refused", String.new(payload)
  end

  it "rejects a client that does not hold the AGE secret key" do
    identity = spec_identity
    wrong = spec_identity
    # The client claims the authorized public key but opens with another
    # private key.
    claimed = AgeSh::Client::Identity.new(identity.public_key, identity.public_bytes, wrong.private_key)
    left, right = UNIXSocket.pair
    client_io = DuplexIO.new(left, left)
    server_io = DuplexIO.new(right, right)
    key = Random::Secure.random_bytes(32)
    client_transport = AuthFlow.client_transport(key)
    server_transport = AuthFlow.server_transport(key)
    transcript = Random::Secure.random_bytes(AgeSh::Crypto::Transcript::DIGEST_SIZE)

    begin
      AuthFlow.authorized_keys_file(identity.public_key) do |path|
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

        # The challenge does not open under the wrong key, so no proof is sent.
        assert_raises(AgeSh::Error) do
          AgeSh::Authentication.client(client_transport, client_io, transcript, "testuser", claimed)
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

  it "refuses a forged proof from the server's side" do
    identity = spec_identity
    seen = AuthFlow.attempt(identity.public_key, identity.public_key)
    assert_equal({false, "Authentication failed"}, seen.result)
    assert_includes seen.error, "Challenge verification failed"
    assert_nil seen.username
  end

  it "rejects a server that answers but cannot confirm the session keys" do
    identity = spec_identity
    client_io, server_io = AuthFlow.pair
    key = Random::Secure.random_bytes(32)
    client_transport = AuthFlow.client_transport(key)
    server_transport = AuthFlow.server_transport(key)
    transcript = Random::Secure.random_bytes(AgeSh::Crypto::Transcript::DIGEST_SIZE)
    challenge = Random::Secure.random_bytes(AgeSh::Constants::CHALLENGE_SIZE)

    spawn do
      # A server that runs the challenge correctly and then sends a success
      # result with the wrong key confirmation.
      request = AgeSh::Framer.read_message(server_io)
      server_transport.recv_record(request)

      challenge_msg, _ = seal_challenge(identity, challenge_plaintext(challenge, transcript))
      AgeSh::Framer.write_frame(server_io, server_transport.send_frame(AgeSh::Constants::TAG_DATA, challenge_msg))

      response = AgeSh::Framer.read_message(server_io)
      server_transport.recv_record(response)

      wrong = AgeSh::Messages.write_auth_result(true, confirmation: Bytes.new(32))
      AgeSh::Framer.write_frame(server_io, server_transport.send_frame(AgeSh::Constants::TAG_DATA, wrong))
    end

    error = assert_raises(AgeSh::Error) do
      AgeSh::Authentication.client(client_transport, client_io, transcript, "testuser", identity)
    end
    assert_includes error.message.to_s, "could not confirm"
  end

  describe "a client facing a bad AUTH_CHALLENGE" do
    it "refuses one of the wrong size and sends no proof" do
      error, sent = run_client_against(spec_identity) do |_, _|
        AgeSh::Messages.write_auth_challenge(Bytes.new(1120), Bytes.new(80))[0, 1000]
      end
      refute_nil error
      refute sent
    end

    it "refuses one whose enc has an all-zero X25519 half and sends no proof" do
      error, sent = run_client_against(spec_identity) do |identity, transcript|
        enc, sealed, _, _ = AgeSh::Crypto::KemWrap.seal(
          challenge_plaintext(Random::Secure.random_bytes(32), transcript),
          identity.public_bytes, AgeSh::Crypto::KemWrap::AUTH)
        # The X25519 share is the last 32 bytes of an X-Wing ciphertext.
        enc[enc.size - 32, 32].fill(0_u8)
        AgeSh::Messages.write_auth_challenge(enc, sealed)
      end
      refute_nil error
      refute sent
    end

    it "refuses one sealed over a different H2 and sends no proof" do
      error, sent = run_client_against(spec_identity) do |identity, _|
        other_h2 = Random::Secure.random_bytes(32)
        message, _ = seal_challenge(identity, challenge_plaintext(Random::Secure.random_bytes(32), other_h2))
        message
      end
      assert_includes error.try(&.message).to_s, "transcript mismatch"
      refute sent
    end

    it "refuses a sealed payload of the wrong length and sends no proof" do
      error, sent = run_client_against(spec_identity) do |identity, _|
        plaintext = Bytes.new(63, 1_u8)
        enc, sealed, _, _ = AgeSh::Crypto::KemWrap.seal(plaintext, identity.public_bytes, AgeSh::Crypto::KemWrap::AUTH)
        # 63 + 16 = 79 bytes does not fit the message, so it is refused there.
        begin
          AgeSh::Messages.write_auth_challenge(enc, sealed)
        rescue AgeSh::Error
          Bytes.new(10)
        end
      end
      refute_nil error
      refute sent
    end
  end

  it "shows a peer without the secret key the same thing whether or not the key is authorized" do
    key = spec_identity.public_key
    other = spec_identity.public_key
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
    identity = spec_identity
    key = identity.public_key

    unlisted = AuthFlow.attempt(key, spec_identity.public_key, identity)
    unknown_user = AuthFlow.attempt(key, nil, identity)

    [unlisted, unknown_user].each do |seen|
      refute_nil seen.challenge_size
      assert_equal({false, "Authentication failed"}, seen.result)
      assert_nil seen.username
    end
    assert_includes unlisted.error, "Unauthorized key for testuser"
    assert_includes unknown_user.error, "No authorized_keys path for testuser"

    listed = AuthFlow.attempt(key, key, identity)
    assert_equal({true, ""}, listed.result)
    assert_equal "testuser", listed.username
  end

  it "refuses a key it cannot seal to without looking at authorization" do
    pq = AgeSh::Crypto::PQKey::PUBLIC_HRP
    low_order = spec_identity.public_bytes.dup
    low_order[low_order.size - 32, 32].fill(0_u8)
    bad_keys = {
      "not bech32"   => "age1notakey",
      "wrong prefix" => "ssh-ed25519 AAAA",
      "classical"    => spec_classical_public_key,
      "wrong hrp"    => Age::Bech32.encode("agex", Bytes.new(1216, 7_u8)),
      "short"        => Age::Bech32.encode(pq, Bytes.new(1215, 7_u8)),
      # Well-formed encodings that X-Wing refuses only when sealing.
      "unreduced ML-KEM key" => Age::Bech32.encode(pq, Bytes.new(1216, 0xFF_u8)),
      "low-order X25519 key" => Age::Bech32.encode(pq, low_order),
    }

    bad_keys.each do |name, key|
      [key, spec_identity.public_key, nil].each do |listed|
        seen = AuthFlow.attempt(key, listed)

        assert_nil seen.challenge_size, name
        assert_equal({false, "Invalid public key format"}, seen.result, name)
        assert_nil seen.username, name
        assert_equal 0, seen.lookups, name
        assert_includes seen.error, "Invalid public key from testuser", name
      end
    end
  end

  it "refuses a 1217-byte key, whose string is over the cap, as a malformed request" do
    seen = AuthFlow.attempt(Age::Bech32.encode(AgeSh::Crypto::PQKey::PUBLIC_HRP, Bytes.new(1217, 7_u8)), nil)
    assert_nil seen.challenge_size
    assert_equal({false, "Malformed authentication request"}, seen.result)
    assert_equal 0, seen.lookups
  end

  it "refuses an oversized key as a malformed request" do
    seen = AuthFlow.attempt("age1pq1" + "q" * 2000, nil)
    assert_nil seen.challenge_size
    assert_equal({false, "Malformed authentication request"}, seen.result)
    assert_equal 0, seen.lookups
  end

  describe "pre-authentication frame bounds" do
    it "derives each bound from the message sizes and the record overhead" do
      assert_equal 17, AgeSh::Constants::RECORD_OVERHEAD
      assert_equal AgeSh::Messages::MAX_AUTH_REQUEST_SIZE + 17, AgeSh::Messages::MAX_AUTH_REQUEST_FRAME
      assert_equal 33 + 17, AgeSh::Messages::MAX_AUTH_RESPONSE_FRAME
      assert_equal 1 + 1120 + 80 + 17, AgeSh::Messages::MAX_AUTH_CHALLENGE_FRAME
      assert_equal AgeSh::Messages::MAX_AUTH_RESULT_SIZE + 17, AgeSh::Messages::MAX_AUTH_RESULT_FRAME
      assert AgeSh::Messages::MAX_AUTH_CHALLENGE_FRAME >= AgeSh::Messages::MAX_AUTH_RESULT_SIZE + AgeSh::Constants::RECORD_OVERHEAD
    end

    it "caps a rejection message when writing and reading it" do
      limit = AgeSh::Messages::MAX_AUTH_RESULT_MESSAGE_SIZE
      encoded = AgeSh::Messages.write_auth_result(false, "x" * limit)
      assert_equal AgeSh::Messages::MAX_AUTH_RESULT_SIZE, encoded.size
      assert_equal({false, "x" * limit, nil}, AgeSh::Messages.read_auth_result(encoded))
      assert_raises(AgeSh::Error) { AgeSh::Messages.write_auth_result(false, "x" * (limit + 1)) }
      too_long = Bytes.new(AgeSh::Messages::MAX_AUTH_RESULT_SIZE + 1, 'x'.ord.to_u8)
      too_long[0] = AgeSh::Constants::MSG_AUTH_RESULT
      too_long[1] = 0x01_u8
      too_long[-1] = 0_u8
      assert_raises(AgeSh::Error) { AgeSh::Messages.read_auth_result(too_long) }
    end

    it "makes the server refuse an oversized header at each read without reading the payload" do
      identity = spec_identity
      key = Random::Secure.random_bytes(32)
      transcript = Random::Secure.random_bytes(AgeSh::Crypto::Transcript::DIGEST_SIZE)
      resolver = AuthFlow.fixed_resolver("/nonexistent")
      request = AuthFlow.client_transport(key).send_frame(
        AgeSh::Constants::TAG_DATA, AgeSh::Messages.write_auth_request("alice", identity.public_key))

      request_bound = AgeSh::Messages::MAX_AUTH_REQUEST_FRAME
      response_bound = AgeSh::Messages::MAX_AUTH_RESPONSE_FRAME
      {request_bound + 1, request_bound + 4096, UInt32::MAX}.each do |length|
        input = spec_stream_with_header(Bytes.empty, length.to_u32)
        error = assert_raises(AgeSh::Error) do
          AgeSh::Authentication.server(AuthFlow.server_transport(key), DuplexIO.new(input, IO::Memory.new), transcript, resolver)
        end
        assert_includes error.message.to_s, "Frame too large: #{length} > #{request_bound}"
        assert_equal 4, input.pos
      end
      {response_bound + 1, response_bound + 4096, UInt32::MAX}.each do |length|
        input = spec_stream_with_header(request, length.to_u32)
        error = assert_raises(AgeSh::Error) do
          AgeSh::Authentication.server(AuthFlow.server_transport(key), DuplexIO.new(input, IO::Memory.new), transcript, resolver)
        end
        assert_includes error.message.to_s, "Frame too large: #{length} > #{response_bound}"
        assert_equal request.size + 4, input.pos
      end
    end

    it "makes the client refuse an oversized header at each read without reading the payload" do
      identity = spec_identity
      key = Random::Secure.random_bytes(32)
      transcript = Random::Secure.random_bytes(AgeSh::Crypto::Transcript::DIGEST_SIZE)
      challenge_bound = AgeSh::Messages::MAX_AUTH_CHALLENGE_FRAME
      result_bound = AgeSh::Messages::MAX_AUTH_RESULT_FRAME

      {challenge_bound + 1, challenge_bound + 4096, UInt32::MAX}.each do |length|
        input = spec_stream_with_header(Bytes.empty, length.to_u32)
        error = assert_raises(AgeSh::Error) do
          AgeSh::Authentication.client(AuthFlow.client_transport(key), DuplexIO.new(input, IO::Memory.new), transcript, "alice", identity)
        end
        assert_includes error.message.to_s, "Frame too large: #{length} > #{challenge_bound}"
        assert_equal 4, input.pos
      end

      plaintext = Bytes.new(AgeSh::Constants::CHALLENGE_SIZE + AgeSh::Crypto::Transcript::DIGEST_SIZE)
      transcript.copy_to(plaintext[AgeSh::Constants::CHALLENGE_SIZE, AgeSh::Crypto::Transcript::DIGEST_SIZE])
      {result_bound + 1, result_bound + 4096, UInt32::MAX}.each do |length|
        # The client's transport must be fresh for every attempt, and so must
        # the server's, as the challenge was sealed under counter 0. So must
        # the identity: Authentication.client wipes the private key once it
        # has opened the challenge, and a wiped key cannot open another
        # challenge, so every attempt builds its own challenge and identity.
        attempt_identity = spec_identity
        attempt_server = AuthFlow.server_transport(key)
        enc, sealed, _, _ = AgeSh::Crypto::KemWrap.seal(plaintext, attempt_identity.public_bytes, AgeSh::Crypto::KemWrap::AUTH)
        challenge = attempt_server.send_frame(AgeSh::Constants::TAG_DATA, AgeSh::Messages.write_auth_challenge(enc, sealed)).dup
        input = spec_stream_with_header(challenge, length.to_u32)
        error = assert_raises(AgeSh::Error) do
          AgeSh::Authentication.client(AuthFlow.client_transport(key), DuplexIO.new(input, IO::Memory.new), transcript, "alice", attempt_identity)
        end
        assert_includes error.message.to_s, "Frame too large: #{length} > #{result_bound}"
        assert_equal challenge.size + 4, input.pos
      end
    end

    it "reads a rejection in the challenge slot at the largest size the server may write" do
      identity = spec_identity
      key = Random::Secure.random_bytes(32)
      message = "x" * AgeSh::Messages::MAX_AUTH_RESULT_MESSAGE_SIZE
      rejection = AuthFlow.server_transport(key).send_frame(
        AgeSh::Constants::TAG_DATA, AgeSh::Messages.write_auth_result(false, message))
      assert rejection.size - 4 <= AgeSh::Messages::MAX_AUTH_CHALLENGE_FRAME
      error = assert_raises(AgeSh::Error) do
        AgeSh::Authentication.client(
          AuthFlow.client_transport(key), DuplexIO.new(IO::Memory.new(rejection.dup), IO::Memory.new),
          Random::Secure.random_bytes(32), "alice", identity)
      end
      # The whole frame was read and parsed, not refused as too large.
      refute_includes error.message.to_s, "Frame too large"
      assert_includes error.message.to_s, "Auth failed: #{"x" * 100}"
    end

    it "accepts a request frame of exactly its bound" do
      key = Random::Secure.random_bytes(32)
      junk = Bytes.new(AgeSh::Messages::MAX_AUTH_REQUEST_SIZE, 'a'.ord.to_u8)
      junk[0] = AgeSh::Constants::MSG_AUTH_REQUEST
      frame = AuthFlow.client_transport(key).send_frame(AgeSh::Constants::TAG_DATA, junk)
      assert_equal AgeSh::Messages::MAX_AUTH_REQUEST_FRAME, frame.size - 4
      input = IO::Memory.new(frame.dup)
      output = IO::Memory.new
      error = assert_raises(AgeSh::Error) do
        AgeSh::Authentication.server(
          AuthFlow.server_transport(key), DuplexIO.new(input, output),
          Random::Secure.random_bytes(32), AuthFlow.fixed_resolver("/nonexistent"))
      end
      # Read in full, then judged as a malformed request, not as too large.
      assert_includes error.message.to_s, "Malformed auth request"
      assert_equal frame.size, input.pos
    end
  end
end

describe "record tags on the authentication records" do
  it "the client refuses a challenge sealed under a wrong tag" do
    AUTH_WRONG_TAGS.each do |tag|
      error = run_client_with_challenge_tag(spec_identity, tag)
      assert_instance_of AgeSh::Error, error
      assert_includes error.try(&.message).to_s, "unexpected record tag"
    end
  end

  it "the client refuses a result sealed under a wrong tag" do
    AUTH_WRONG_TAGS.each do |tag|
      error = run_client_with_result_tag(spec_identity, tag)
      assert_instance_of AgeSh::Error, error
      assert_includes error.try(&.message).to_s, "unexpected record tag"
    end
  end

  it "the server refuses a request sealed under a wrong tag" do
    identity = spec_identity
    AUTH_WRONG_TAGS.each do |tag|
      error = run_server_with_request_tag(identity, tag)
      assert_instance_of AgeSh::Error, error
      assert_includes error.try(&.message).to_s, "unexpected record tag"
    end
  end

  it "the server refuses a response sealed under a wrong tag" do
    identity = spec_identity
    AUTH_WRONG_TAGS.each do |tag|
      error = run_server_with_response_tag(identity, tag)
      assert_instance_of AgeSh::Error, error
      assert_includes error.try(&.message).to_s, "unexpected record tag"
    end
  end
end
