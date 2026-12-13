require "age-crystal"

module AgeSh
  module Crypto
    # Seals a challenge to an X-Wing public key. It is used for both the host
    # challenge (sealed to the server's host key) and the auth challenge (sealed
    # to the client's identity key); the two differ only in their `Labels`.
    #
    # The proof is always an HMAC under `proof_key`, which is derived from the
    # X-Wing shared secret through the key schedule. The raw shared secret is
    # never used as a key here; it is handed back only so the caller can mix it
    # into the transport key, and the caller zeroizes it.
    module KemWrap
      # Info labels of the two key derivations of one wrap.
      record Labels, wrap_key_info : String, proof_key_info : String

      HOST = Labels.new(Constants::V9_HOST_WRAP_KEY_INFO, Constants::V9_HOST_PROOF_KEY_INFO)
      AUTH = Labels.new(Constants::V9_AUTH_WRAP_KEY_INFO, Constants::V9_AUTH_PROOF_KEY_INFO)

      TAG_SIZE = 16
      FAILED   = "Challenge could not be opened"

      # A wrap key is used for exactly one message, because every seal makes a
      # fresh encapsulation, so the fixed zero nonce is never reused under a key.
      private ZERO_NONCE = Bytes.new(12)

      # Returns `{enc, sealed, proof_key, shared_secret}`. `proof_key` stays with
      # the sealing side: it checks the MAC the recipient answers with.
      def self.seal(plaintext : Bytes, recipient_pk : Bytes, labels : Labels) : {Bytes, Bytes, Bytes, Bytes}
        raise Error.new("Payload must not be empty") if plaintext.empty?
        raise Error.new("Recipient key must be #{PQKey::PUBLIC_KEY_SIZE} bytes") unless recipient_pk.size == PQKey::PUBLIC_KEY_SIZE

        ss, enc = PQKey.encap(recipient_pk)
        wrap_key, proof_key = derive(ss, enc, recipient_pk, labels)
        begin
          sealed = Age::ChaCha20Poly1305.encrypt(wrap_key, ZERO_NONCE, plaintext)
        rescue Age::Error
          Age::Secure.zeroize(proof_key)
          Age::Secure.zeroize(ss)
          raise Error.new("Challenge could not be sealed")
        ensure
          Age::Secure.zeroize(wrap_key)
        end
        {enc, sealed, proof_key, ss}
      end

      # Returns `{plaintext, proof_key, shared_secret}`. Nothing derived from the
      # shared secret is returned or left usable unless the AEAD opened; every
      # failure raises the same error.
      def self.open(
        enc : Bytes,
        sealed : Bytes,
        private_key : Age::HPKE::XWingSuite::PrivateKey,
        recipient_pk : Bytes,
        labels : Labels,
      ) : {Bytes, Bytes, Bytes}
        raise Error.new(FAILED) unless enc.size == PQKey::CIPHERTEXT_SIZE
        raise Error.new(FAILED) unless recipient_pk.size == PQKey::PUBLIC_KEY_SIZE
        raise Error.new(FAILED) if sealed.size < TAG_SIZE + 1

        ss = begin
          PQKey.decap(private_key, enc)
        rescue Error
          raise Error.new(FAILED)
        end
        wrap_key, proof_key = derive(ss, enc, recipient_pk, labels)
        begin
          plaintext = Age::ChaCha20Poly1305.decrypt(wrap_key, ZERO_NONCE, sealed)
        rescue Age::Error
          Age::Secure.zeroize(proof_key)
          Age::Secure.zeroize(ss)
          raise Error.new(FAILED)
        ensure
          Age::Secure.zeroize(wrap_key)
        end
        {plaintext, proof_key, ss}
      end

      # prk = Extract(SHA-256(enc || recipient_pk), ss); both keys are Expand
      # outputs of prk under their own labels. Returns `{wrap_key, proof_key}`.
      private def self.derive(ss : Bytes, enc : Bytes, recipient_pk : Bytes, labels : Labels) : {Bytes, Bytes}
        salt_input = Bytes.new(enc.size + recipient_pk.size)
        enc.copy_to(salt_input)
        recipient_pk.copy_to(salt_input + enc.size)
        salt = Age::SHA256.digest(salt_input)
        prk = KDF.extract(salt, ss)
        begin
          {KDF.expand(prk, labels.wrap_key_info.to_slice, 32), KDF.expand(prk, labels.proof_key_info.to_slice, 32)}
        ensure
          Age::Secure.zeroize(prk)
        end
      end
    end
  end
end
