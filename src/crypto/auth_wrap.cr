require "age-crystal"

module AgeSh
  module Crypto
    # Wraps and unwraps the authentication challenge using the X25519 + HKDF +
    # ChaCha20-Poly1305 construction of AGE file encryption, but with an HKDF
    # info label chosen by the caller (Constants::AUTH_WRAP_INFO or
    # HOST_WRAP_INFO), never Age::X25519_INFO. An age file stanza made for the
    # same identity therefore does not open as a challenge, and a client
    # challenge does not open as a host challenge. There is deliberately no
    # default label.
    #
    # This proves that the client holds the private key corresponding to the
    # public key in authorized_keys, without exposing the secret key.
    module AuthWrap
      private ZERO_NONCE = Bytes.new(12)
      private TAG_SIZE   = 16

      # Wrap a payload for a recipient's AGE public key.
      # Returns {ephemeral_public_key, wrapped (payload + 16-byte tag)}.
      def self.wrap(payload : Bytes, recipient_pub_bytes : Bytes, info : String) : {Bytes, Bytes}
        ephem_pub, wrapped, _shared = wrap_with_shared(payload, recipient_pub_bytes, info)
        {ephem_pub, wrapped}
      end

      # Wrap a payload and also return the X25519 shared secret the wrap is built
      # on. The wrapping side keeps it as the MAC key that the unwrapping side
      # proves possession of the secret key with.
      def self.wrap_with_shared(payload : Bytes, recipient_pub_bytes : Bytes, info : String) : {Bytes, Bytes, Bytes}
        raise Error.new("Payload must not be empty") if payload.empty?
        raise Error.new("Recipient pubkey must be 32 bytes") unless recipient_pub_bytes.size == 32

        ephem_priv, ephem_pub = Age::X25519.generate_keypair
        shared = shared_secret(ephem_priv, recipient_pub_bytes)

        salt = Bytes.new(64)
        ephem_pub.copy_to(salt[0, 32])
        recipient_pub_bytes.copy_to(salt[32, 32])

        wrap_key = Age::HKDF.sha256(shared, salt, info.to_slice, 32)
        begin
          wrapped = Age::ChaCha20Poly1305.encrypt(wrap_key, ZERO_NONCE, payload)
        rescue ex : Age::Error
          raise Error.new(ex.message)
        end

        Age::Secure.zeroize(ephem_priv, wrap_key)
        {ephem_pub, wrapped, shared}
      end

      # Unwrap a payload using the client's AGE secret key.
      # pub_bytes is the caller's own public key (avoids a redundant scalar mult).
      # Returns the plaintext payload if successful.
      def self.unwrap(ephemeral_pub : Bytes, wrapped : Bytes, secret_key_bytes : Bytes, pub_bytes : Bytes, info : String) : Bytes
        unwrap_with_shared(ephemeral_pub, wrapped, secret_key_bytes, pub_bytes, info).first
      end

      # Unwrap a payload and also return the X25519 shared secret the wrap was
      # built on. The secret is a valid MAC key for the two parties only: a
      # client can prove it holds the AGE secret key by MACing over the
      # unwrapped challenge instead of echoing a hash of public data.
      def self.unwrap_with_shared(
        ephemeral_pub : Bytes,
        wrapped : Bytes,
        secret_key_bytes : Bytes,
        pub_bytes : Bytes,
        info : String,
      ) : {Bytes, Bytes}
        raise Error.new("Ephemeral pubkey must be 32 bytes") unless ephemeral_pub.size == 32
        raise Error.new("Wrapped payload must be at least #{TAG_SIZE + 1} bytes") if wrapped.size < TAG_SIZE + 1
        raise Error.new("Secret key must be 32 bytes") unless secret_key_bytes.size == 32
        raise Error.new("Public key must be 32 bytes") unless pub_bytes.size == 32

        shared = shared_secret(secret_key_bytes, ephemeral_pub)

        salt = Bytes.new(64)
        ephemeral_pub.copy_to(salt[0, 32])
        pub_bytes.copy_to(salt[32, 32])

        wrap_key = Age::HKDF.sha256(shared, salt, info.to_slice, 32)
        begin
          plaintext = Age::ChaCha20Poly1305.decrypt(wrap_key, ZERO_NONCE, wrapped)
        rescue ex : Age::Error
          raise Error.new(ex.message)
        end
        Age::Secure.zeroize(wrap_key)
        {plaintext, shared}
      end

      # A peer key can be a low-order point, which the shard rejects by raising
      # its own Age::Error. During a handshake that is a hostile protocol input,
      # not an internal bug, so it is re-raised as this project's error that a
      # CLI can print instead of escaping as a client backtrace.
      private def self.shared_secret(private_key : Bytes, peer_public : Bytes) : Bytes
        Age::X25519.shared_secret(private_key, peer_public)
      rescue ex : Age::Error
        raise Error.new("X25519 key exchange rejected: #{ex.message}")
      end
    end
  end
end
