require "age-crystal"

module AgeSh
  # Challenge-response authentication using AGE identity keys.
  #
  # The server wraps a random challenge using the client's AGE public key
  # (same X25519+HKDF+ChaCha20Poly1305 flow as AGE file encryption). The client
  # unwraps it and answers with an HMAC keyed by the wrap's shared secret, which
  # it can only compute with the AGE secret key it claims. The challenge is never
  # sent in the clear, so the answer proves possession instead of echoing public
  # data, and both the wrapped plaintext and the answer include the handshake
  # transcript, so a relay that splices two handshakes together cannot pass.
  module Authentication
    # Client-side authentication. Proves possession of the AGE secret key.
    # Raises Error on auth failure.
    def self.client(
      transport : Transport::Session,
      io : IO,
      transcript : Bytes,
      username : String,
      pubkey_str : String,
      secret_key_bytes : Bytes,
      pub_bytes : Bytes,
    ) : Nil
      # Send auth request
      request = Messages.write_auth_request(username, pubkey_str)
      Framer.write_frame(io, transport.send_frame(Constants::TAG_DATA, request))

      # Read auth challenge (or rejection if key is unauthorized)
      encrypted_challenge = Framer.read_message(io)
      _, challenge_data = transport.recv_record(encrypted_challenge)
      first = challenge_data[0]?
      raise Error.new("Auth failed: empty auth payload") unless first
      if first == Constants::MSG_AUTH_RESULT
        success, message, _confirmation = Messages.read_auth_result(challenge_data)
        raise Error.new("Auth failed: #{Sanitize.text(message)}") unless success
        raise Error.new("Auth failed: server sent a result instead of a challenge")
      elsif first != Constants::MSG_AUTH_CHALLENGE
        raise Error.new("Auth failed: unexpected message 0x#{first.to_s(16)} from server")
      end

      ephemeral_pub, wrapped = Messages.read_auth_challenge(challenge_data)
      decrypted, wrap_secret = Crypto::AuthWrap.unwrap_with_shared(ephemeral_pub, wrapped, secret_key_bytes, pub_bytes, Constants::AUTH_WRAP_INFO)
      expected_size = Constants::CHALLENGE_SIZE + Crypto::Transcript::DIGEST_SIZE
      unless decrypted.size == expected_size
        raise Error.new("Auth failed: wrapped payload is #{decrypted.size} bytes, expected #{expected_size}")
      end
      challenge = decrypted[0, Constants::CHALLENGE_SIZE]
      server_transcript = decrypted[Constants::CHALLENGE_SIZE, Crypto::Transcript::DIGEST_SIZE]

      # The wrapped transcript proves the server saw the same handshake we did.
      unless Age::ConstantTime.eq(server_transcript, transcript)
        raise Error.new("Auth failed: transcript mismatch")
      end

      # Send a proof keyed by the wrap secret, so only a holder of the AGE
      # secret key can produce it
      response = Messages.write_auth_response(Crypto::Transcript.proof(wrap_secret, challenge, transcript))
      Age::Secure.zeroize(wrap_secret, challenge, decrypted)
      Framer.write_frame(io, transport.send_frame(Constants::TAG_DATA, response))

      # Read auth result and verify the server's key confirmation
      encrypted_result = Framer.read_message(io)
      _, result_data = transport.recv_record(encrypted_result)
      success, message, confirmation = Messages.read_auth_result(result_data)
      raise Error.new("Auth failed: #{Sanitize.text(message)}") unless success
      expected_confirmation = Crypto::Transcript.confirmation(transport.recv, transcript)
      unless confirmation && Age::ConstantTime.eq(confirmation, expected_confirmation)
        raise Error.new("Auth failed: the server could not confirm the session keys")
      end

      Logger.debug("Client authentication successful")
    end

    # Server-side authentication. Returns the username on success.
    # key_resolver is called with the username and returns the authorized_keys
    # path to check together with the uid that must own it, which is the uid the
    # session would run as. A nil result denies authentication.
    # `peer` is the client's address, quoted in the log lines.
    # Raises Error on auth failure.
    #
    # Every usable key is challenged, and authorization is only looked up once
    # the proof has verified. A peer without the secret key therefore sees the
    # same thing whether the key is listed, unlisted or the user does not exist,
    # so it cannot test which public keys an account accepts.
    def self.server(
      transport : Transport::Session,
      io : IO,
      transcript : Bytes,
      key_resolver : Proc(String, {String, LibC::UidT}?),
      peer : String = "unknown",
    ) : String
      # Read auth request
      encrypted_request = Framer.read_message(io)
      _, request_data = transport.recv_record(encrypted_request)
      username, pubkey_str = begin
        Messages.read_auth_request(request_data)
      rescue ex : Error
        send_auth_result(transport, io, false, "Malformed authentication request")
        raise Error.new("Malformed auth request: #{ex.message}")
      end

      Logger.info("Auth attempt from #{Sanitize.text(peer)}: user=#{Sanitize.text(username)} key=#{Sanitize.text(pubkey_prefix(pubkey_str))}")

      # Generate the challenge, wrap it together with the transcript, and keep
      # the wrap's shared secret: the proof has to be keyed by it.
      challenge = Random::Secure.random_bytes(Constants::CHALLENGE_SIZE)
      plaintext = Bytes.new(Constants::CHALLENGE_SIZE + Crypto::Transcript::DIGEST_SIZE)
      challenge.copy_to(plaintext[0, Constants::CHALLENGE_SIZE])
      transcript.copy_to(plaintext[Constants::CHALLENGE_SIZE, Crypto::Transcript::DIGEST_SIZE])

      # A key that cannot be wrapped to is refused here, on its own merits:
      # nothing about the user or authorized_keys has been looked at yet.
      ephemeral_pub, wrapped, wrap_secret = begin
        wrap_to(pubkey_str, plaintext)
      rescue ex : Error | Age::Error
        send_auth_result(transport, io, false, "Invalid public key format")
        raise Error.new("Invalid public key from #{Sanitize.text(username)}: #{Sanitize.text(ex.message || "")}")
      end

      # Send challenge. The challenge itself only ever travels inside the wrap.
      challenge_msg = Messages.write_auth_challenge(ephemeral_pub, wrapped)
      Framer.write_frame(io, transport.send_frame(Constants::TAG_DATA, challenge_msg))

      # Read response
      encrypted_response = Framer.read_message(io)
      _, response_data = transport.recv_record(encrypted_response)
      response = Messages.read_auth_response(response_data)

      # Verify the proof is the MAC over this challenge and transcript
      expected = Crypto::Transcript.proof(wrap_secret, challenge, transcript)
      verified = Age::ConstantTime.eq(response, expected)
      Age::Secure.zeroize(wrap_secret, challenge, plaintext, expected)
      unless verified
        send_auth_result(transport, io, false, "Authentication failed")
        raise Error.new("Challenge verification failed for #{Sanitize.text(username)}")
      end

      # Check authorized_keys using the per-user path and uid from the resolver
      target = key_resolver.call(username)
      if target.nil?
        send_auth_result(transport, io, false, "Authentication failed")
        raise Error.new("No authorized_keys path for #{Sanitize.text(username)}")
      end
      path, target_uid = target
      unless AuthorizedKeys.authorized?(path, pubkey_str, target_uid)
        send_auth_result(transport, io, false, "Authentication failed")
        raise Error.new("Unauthorized key for #{Sanitize.text(username)}")
      end

      confirmation = Crypto::Transcript.confirmation(transport.send, transcript)
      send_auth_result(transport, io, true, confirmation: confirmation)
      Logger.info("Auth success from #{Sanitize.text(peer)}: user=#{Sanitize.text(username)}")
      username
    end

    # Wraps `plaintext` to the recipient `pubkey_str` names. Raises Error or
    # Age::Error for a string that is not an age public key, decodes to the
    # wrong length, or is a low-order point.
    private def self.wrap_to(pubkey_str : String, plaintext : Bytes) : {Bytes, Bytes, Bytes}
      hrp, pub_bytes = Age::Bech32.decode(Age::PublicKey.new(pubkey_str).value)
      raise Error.new("not an age X25519 public key") unless hrp == "age" && pub_bytes.size == 32
      Crypto::AuthWrap.wrap_with_shared(plaintext, pub_bytes, Constants::AUTH_WRAP_INFO)
    end

    # A key is public, but it still ends up in a log line, so only a short
    # prefix is quoted and a short one does not raise.
    private def self.pubkey_prefix(pubkey : String) : String
      pubkey.size > 20 ? "#{pubkey[0, 20]}..." : pubkey
    end

    private def self.send_auth_result(
      transport : Transport::Session,
      io : IO,
      success : Bool,
      message : String = "",
      confirmation : Bytes? = nil,
    ) : Nil
      result = Messages.write_auth_result(success, message, confirmation)
      Framer.write_frame(io, transport.send_frame(Constants::TAG_DATA, result))
    end
  end
end
