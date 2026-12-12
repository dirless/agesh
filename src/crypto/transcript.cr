require "age-crystal"
require "digest/sha256"

module AgeSh
  module Crypto
    # Binds the authentication challenge-response to the handshake that produced
    # the transport keys, so a relay cannot splice two independent sessions.
    module Transcript
      PUBKEY_SIZE = 32
      DIGEST_SIZE = 32

      # SHA256(label || version || client_pub || server_pub || host_pub || nonce).
      #
      # Everything that identifies this session on the wire is inside: the
      # protocol version (so a downgrade cannot go unnoticed), both ephemeral
      # keys, the server's long-term host key and the client's nonce. A proof
      # over this digest is therefore bound to one exact connection.
      def self.digest(
        client_pub : Bytes,
        server_pub : Bytes,
        host_pub : Bytes,
        nonce : Bytes,
        version : UInt8 = Constants::PROTOCOL_VERSION,
      ) : Bytes
        require_size!(client_pub, PUBKEY_SIZE, "Client pubkey")
        require_size!(server_pub, PUBKEY_SIZE, "Server pubkey")
        require_size!(host_pub, PUBKEY_SIZE, "Host pubkey")
        require_size!(nonce, Constants::NONCE_SIZE, "Client nonce")

        io = IO::Memory.new(Constants::TRANSCRIPT_INFO.bytesize + 1 + PUBKEY_SIZE * 3 + Constants::NONCE_SIZE)
        io.write(Constants::TRANSCRIPT_INFO.to_slice)
        io.write_byte(version)
        io.write(client_pub)
        io.write(server_pub)
        io.write(host_pub)
        io.write(nonce)
        Digest::SHA256.digest(io.to_slice).to_slice.dup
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

      # HMAC-SHA256(wrap_secret, label || material): the server's answer to the
      # host key challenge.
      #
      # The material is public, so echoing it would prove nothing. `wrap_secret`
      # is known only to the client that made the wrap and to the holder of the
      # host secret key.
      def self.host_proof(wrap_secret : Bytes, material : Bytes) : Bytes
        require_size!(wrap_secret, 32, "Wrap secret")
        Age::HMAC.digest(wrap_secret, material(Constants::HOST_PROOF_INFO, material))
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
