require "../support/minitest_helper"

# A client/server transport pair derived from one key: the client's send
# direction and the server's receive direction end up with the same key, which
# is what makes the key confirmation checkable by the peer.
private def transcript_transports
  key = Random::Secure.random_bytes(32)
  {
    AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Client),
    AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Server),
  }
end

# 32 random bytes: a pubkey, a nonce-sized value or a digest, wherever one is needed.
private def random_32_bytes
  Random::Secure.random_bytes(AgeSh::Crypto::Transcript::DIGEST_SIZE)
end

describe AgeSh::Crypto::Transcript do
  describe ".proof" do
    it "is deterministic and 32 bytes" do
      wrap_secret = Random::Secure.random_bytes(32)
      challenge = Random::Secure.random_bytes(AgeSh::Constants::CHALLENGE_SIZE)
      transcript = random_32_bytes

      first = AgeSh::Crypto::Transcript.proof(wrap_secret, challenge, transcript)
      second = AgeSh::Crypto::Transcript.proof(wrap_secret, challenge, transcript)

      assert_equal second, first
      assert_equal 32, first.size
    end

    it "changes when the wrap secret, the challenge or the transcript changes" do
      wrap_secret = Random::Secure.random_bytes(32)
      challenge = Random::Secure.random_bytes(AgeSh::Constants::CHALLENGE_SIZE)
      transcript = random_32_bytes
      base = AgeSh::Crypto::Transcript.proof(wrap_secret, challenge, transcript)

      refute_equal base,
        AgeSh::Crypto::Transcript.proof(Random::Secure.random_bytes(32), challenge, transcript)
      refute_equal base,
        AgeSh::Crypto::Transcript.proof(wrap_secret, Random::Secure.random_bytes(
          AgeSh::Constants::CHALLENGE_SIZE), transcript)
      refute_equal base,
        AgeSh::Crypto::Transcript.proof(wrap_secret, challenge, random_32_bytes)
    end

    it "raises for inputs of the wrong size" do
      wrap_secret = Random::Secure.random_bytes(32)
      challenge = Random::Secure.random_bytes(AgeSh::Constants::CHALLENGE_SIZE)
      transcript = random_32_bytes

      assert_raises(AgeSh::Error) do
        AgeSh::Crypto::Transcript.proof(Bytes.new(31), challenge, transcript)
      end
      assert_raises(AgeSh::Error) do
        AgeSh::Crypto::Transcript.proof(wrap_secret, Bytes.new(AgeSh::Constants::CHALLENGE_SIZE - 1), transcript)
      end
      assert_raises(AgeSh::Error) do
        AgeSh::Crypto::Transcript.proof(wrap_secret, challenge, Bytes.new(31))
      end
    end
  end

  describe ".confirmation" do
    it "is checkable by the peer's opposite-direction key" do
      client, server = transcript_transports
      transcript = random_32_bytes

      # The client confirms with the key it sends under; the server checks it
      # with the key it receives under, and both derive it from the same
      # transport key.
      from_client = AgeSh::Crypto::Transcript.confirmation(client.send, transcript)
      from_server = AgeSh::Crypto::Transcript.confirmation(server.recv, transcript)

      assert_equal from_client, from_server
      assert_equal 32, from_client.size
    end

    it "is bound to the direction key and to the transcript" do
      client, _server = transcript_transports
      transcript = random_32_bytes
      base = AgeSh::Crypto::Transcript.confirmation(client.send, transcript)

      # A peer that holds the other direction's key must not be able to
      # produce an acceptable confirmation.
      refute_equal base, AgeSh::Crypto::Transcript.confirmation(client.recv, transcript)
      refute_equal base, AgeSh::Crypto::Transcript.confirmation(client.send, random_32_bytes)
    end

    it "raises for a transcript of the wrong size" do
      client, _server = transcript_transports

      assert_raises(AgeSh::Error) do
        AgeSh::Crypto::Transcript.confirmation(client.send, Bytes.new(31))
      end
    end
  end
end
