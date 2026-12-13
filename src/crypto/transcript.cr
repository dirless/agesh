require "age-crystal"

module AgeSh
  module Crypto
    # Transcript hashes and proofs. Every hashed field has a fixed length, which
    # is enforced, so the plain concatenation is unambiguous. H1 and H2 bind the
    # handshake; the authentication proof is bound to H2, so a relay cannot
    # splice two independent sessions.
    module Transcript
      DIGEST_SIZE = 32

      HOST_CHALLENGE_SEALED_SIZE = DIGEST_SIZE + 16

      # H1 = SHA-256(label || version || nonce || ek || ct || host_pk): binds
      # the client nonce, the ephemeral key exchange and the host key.
      def self.relay_binding(
        nonce : Bytes,
        ek : Bytes,
        ct : Bytes,
        host_pk : Bytes,
        version : UInt8 = Constants::PROTOCOL_VERSION,
      ) : Bytes
        require_size!(nonce, Constants::NONCE_SIZE, "Client nonce")
        require_size!(ek, PQKey::PUBLIC_KEY_SIZE, "Ephemeral key")
        require_size!(ct, PQKey::CIPHERTEXT_SIZE, "Ciphertext")
        require_size!(host_pk, PQKey::PUBLIC_KEY_SIZE, "Host key")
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
        require_size!(h1, DIGEST_SIZE, "H1")
        require_size!(host_challenge_enc, PQKey::CIPHERTEXT_SIZE, "Host challenge encapsulation")
        require_size!(host_challenge_ct, HOST_CHALLENGE_SEALED_SIZE, "Sealed host challenge")
        require_size!(host_proof, DIGEST_SIZE, "Host proof")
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
        require_size!(proof_key, 32, "Proof key")
        require_size!(challenge, Constants::CHALLENGE_SIZE, "Challenge")
        require_size!(h2, DIGEST_SIZE, "H2")
        io = IO::Memory.new
        io.write(Constants::V9_AUTH_PROOF_INFO.to_slice)
        io.write(challenge)
        io.write(h2)
        Age::HMAC.digest(proof_key, io.to_slice)
      end

      # HMAC-SHA256(proof_key, h1): the server's proof that it opened the host
      # challenge.
      def self.host_proof_v9(proof_key : Bytes, h1 : Bytes) : Bytes
        require_size!(proof_key, 32, "Proof key")
        require_size!(h1, DIGEST_SIZE, "H1")
        Age::HMAC.digest(proof_key, h1)
      end

      # direction.mac(label || h2). The key confirmation is never part of any
      # hash.
      def self.confirmation_v9(direction : Transport::Direction, h2 : Bytes) : Bytes
        require_size!(h2, DIGEST_SIZE, "H2")
        io = IO::Memory.new
        io.write(Constants::V9_KEY_CONFIRM_INFO.to_slice)
        io.write(h2)
        direction.mac(io.to_slice)
      end

      # HMAC-SHA256(wrap_secret, label || challenge || transcript).
      #
      # `wrap_secret` is the X25519 shared secret of the AGE wrap that carried
      # the challenge, so only the holder of the client's AGE secret key can
      # produce the proof. The challenge itself never travels in the clear,
      # which is what makes an observed proof useless to anyone else.
      def self.proof(wrap_secret : Bytes, challenge : Bytes, transcript : Bytes) : Bytes
        require_size!(wrap_secret, 32, "Wrap secret")
        require_size!(challenge, Constants::CHALLENGE_SIZE, "Challenge")
        require_size!(transcript, DIGEST_SIZE, "Transcript")
        Age::HMAC.digest(wrap_secret, material(Constants::AUTH_PROOF_INFO, challenge, transcript))
      end

      # HMAC-SHA256(direction_mac_key, label || transcript): the key confirmation a
      # peer sends once both sides have derived the transport keys, so the other
      # end knows the session keys match before trusting any session data. The
      # peer checks it under its own opposite-direction key.
      def self.confirmation(direction : Transport::Direction, transcript : Bytes) : Bytes
        require_size!(transcript, DIGEST_SIZE, "Transcript")
        direction.mac(material(Constants::AUTH_CONFIRM_INFO, transcript))
      end

      private def self.material(label : String, *parts : Bytes) : Bytes
        size = label.bytesize
        parts.each { |part| size += part.size }
        io = IO::Memory.new(size)
        io.write(label.to_slice)
        parts.each { |part| io.write(part) }
        io.to_slice
      end

      private def self.require_size!(value : Bytes, size : Int32, name : String) : Nil
        raise Error.new("#{name} must be #{size} bytes") unless value.size == size
      end
    end
  end
end
