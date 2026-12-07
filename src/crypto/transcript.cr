require "digest/sha256"

module AgeSh
  module Crypto
    # Binds the authentication challenge-response to the handshake that produced
    # the transport keys, so a relay cannot splice two independent sessions.
    module Transcript
      PUBKEY_SIZE = 32
      DIGEST_SIZE = 32

      # SHA256(client_ephemeral_pub || server_ephemeral_pub).
      def self.digest(client_pub : Bytes, server_pub : Bytes) : Bytes
        raise Error.new("Client pubkey must be #{PUBKEY_SIZE} bytes") unless client_pub.size == PUBKEY_SIZE
        raise Error.new("Server pubkey must be #{PUBKEY_SIZE} bytes") unless server_pub.size == PUBKEY_SIZE

        material = Bytes.new(PUBKEY_SIZE * 2)
        client_pub.copy_to(material[0, PUBKEY_SIZE])
        server_pub.copy_to(material[PUBKEY_SIZE, PUBKEY_SIZE])
        digest = Bytes.new(DIGEST_SIZE)
        Digest::SHA256.digest(material).to_slice.copy_to(digest)
        digest
      end

      # SHA256(challenge || transcript), the proof of key possession and session.
      def self.proof(challenge : Bytes, transcript : Bytes) : Bytes
        raise Error.new("Challenge must be #{Constants::CHALLENGE_SIZE} bytes") unless challenge.size == Constants::CHALLENGE_SIZE
        raise Error.new("Transcript must be #{DIGEST_SIZE} bytes") unless transcript.size == DIGEST_SIZE

        material = Bytes.new(Constants::CHALLENGE_SIZE + DIGEST_SIZE)
        challenge.copy_to(material[0, Constants::CHALLENGE_SIZE])
        transcript.copy_to(material[Constants::CHALLENGE_SIZE, DIGEST_SIZE])
        proof = Bytes.new(DIGEST_SIZE)
        Digest::SHA256.digest(material).to_slice.copy_to(proof)
        proof
      end
    end
  end
end
