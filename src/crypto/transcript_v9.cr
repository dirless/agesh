require "age-crystal"

module AgeSh
  module Crypto
    # Version 9 transcript hashes and proofs. Every hashed field has a fixed
    # length, which is enforced, so the plain concatenation is unambiguous.
    module Transcript
      HOST_CHALLENGE_SEALED_SIZE = Transcript::DIGEST_SIZE + 16

      # H1 = SHA-256(label || version || nonce || ek || ct || host_pk): binds
      # the client nonce, the ephemeral key exchange and the host key.
      def self.relay_binding(
        nonce : Bytes,
        ek : Bytes,
        ct : Bytes,
        host_pk : Bytes,
        version : UInt8 = Constants::PROTOCOL_VERSION_V9,
      ) : Bytes
        require_size_v9!(nonce, Constants::NONCE_SIZE, "Client nonce")
        require_size_v9!(ek, PQKey::PUBLIC_KEY_SIZE, "Ephemeral key")
        require_size_v9!(ct, PQKey::CIPHERTEXT_SIZE, "Ciphertext")
        require_size_v9!(host_pk, PQKey::PUBLIC_KEY_SIZE, "Host key")
        io = IO::Memory.new
        io.write(Constants::V9_H1_INFO.to_slice)
        io.write_byte(version)
        io.write(nonce)
        io.write(ek)
        io.write(ct)
        io.write(host_pk)
        Age::SHA256.digest(io.to_slice)
      end

      # H2 = SHA-256(label || h1 || host_challenge_enc || host_challenge_ct ||
      # host_proof). All fields are fixed-length (32, 1120, 48 and 32 bytes),
      # which is enforced.
      def self.session_hash(h1 : Bytes, host_challenge_enc : Bytes, host_challenge_ct : Bytes, host_proof : Bytes) : Bytes
        require_size_v9!(h1, DIGEST_SIZE, "H1")
        require_size_v9!(host_challenge_enc, PQKey::CIPHERTEXT_SIZE, "Host challenge encapsulation")
        require_size_v9!(host_challenge_ct, HOST_CHALLENGE_SEALED_SIZE, "Sealed host challenge")
        require_size_v9!(host_proof, DIGEST_SIZE, "Host proof")
        io = IO::Memory.new
        io.write(Constants::V9_H2_INFO.to_slice)
        io.write(h1)
        io.write(host_challenge_enc)
        io.write(host_challenge_ct)
        io.write(host_proof)
        Age::SHA256.digest(io.to_slice)
      end

      # HMAC-SHA256(proof_key, label || challenge || h2).
      def self.auth_proof_v9(proof_key : Bytes, challenge : Bytes, h2 : Bytes) : Bytes
        require_size_v9!(proof_key, 32, "Proof key")
        require_size_v9!(challenge, Constants::CHALLENGE_SIZE, "Challenge")
        require_size_v9!(h2, DIGEST_SIZE, "H2")
        io = IO::Memory.new
        io.write(Constants::V9_AUTH_PROOF_INFO.to_slice)
        io.write(challenge)
        io.write(h2)
        Age::HMAC.digest(proof_key, io.to_slice)
      end

      # HMAC-SHA256(proof_key, h1): the server's proof that it opened the host
      # challenge.
      def self.host_proof_v9(proof_key : Bytes, h1 : Bytes) : Bytes
        require_size_v9!(proof_key, 32, "Proof key")
        require_size_v9!(h1, DIGEST_SIZE, "H1")
        Age::HMAC.digest(proof_key, h1)
      end

      # direction.mac(label || h2). The key confirmation is never part of any
      # hash.
      def self.confirmation_v9(direction : Transport::Direction, h2 : Bytes) : Bytes
        require_size_v9!(h2, DIGEST_SIZE, "H2")
        io = IO::Memory.new
        io.write(Constants::V9_KEY_CONFIRM_INFO.to_slice)
        io.write(h2)
        direction.mac(io.to_slice)
      end

      private def self.require_size_v9!(value : Bytes, size : Int32, name : String) : Nil
        raise Error.new("#{name} must be #{size} bytes") unless value.size == size
      end
    end
  end
end
