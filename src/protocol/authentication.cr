require "age-crystal"

module AgeSh
  # Challenge-response authentication using AGE identity keys.
  #
  # The server wraps a random challenge using the client's AGE public key
  # (same X25519+HKDF+ChaCha20Poly1305 flow as AGE file encryption).
  # The client unwraps it to prove possession of the corresponding secret key.
  # Both the wrapped plaintext and the response proof include the handshake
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
        success, message = Messages.read_auth_result(challenge_data)
        raise Error.new("Auth failed: #{message}") unless success
        raise Error.new("Auth failed: server sent a result instead of a challenge")
      elsif first != Constants::MSG_AUTH_CHALLENGE
        raise Error.new("Auth failed: unexpected message 0x#{first.to_s(16)} from server")
      end
      challenge, ephemeral_pub, wrapped = Messages.read_auth_challenge(challenge_data)

      # Unwrap the challenge and transcript (pass pub_bytes to skip redundant scalar mult)
      decrypted = Crypto::AuthWrap.unwrap(ephemeral_pub, wrapped, secret_key_bytes, pub_bytes)
      expected_size = Constants::CHALLENGE_SIZE + Crypto::Transcript::DIGEST_SIZE
      unless decrypted.size == expected_size
        raise Error.new("Auth failed: wrapped payload is #{decrypted.size} bytes, expected #{expected_size}")
      end
      server_challenge = decrypted[0, Constants::CHALLENGE_SIZE]
      server_transcript = decrypted[Constants::CHALLENGE_SIZE, Crypto::Transcript::DIGEST_SIZE]

      # Verify the server issued this challenge and saw the same handshake
      raise Error.new("Auth failed: challenge mismatch") unless constant_time_eq(server_challenge, challenge)
      raise Error.new("Auth failed: transcript mismatch") unless constant_time_eq(server_transcript, transcript)

      # Send the proof, bound to the challenge and the handshake transcript
      response = Messages.write_auth_response(Crypto::Transcript.proof(challenge, transcript))
      Framer.write_frame(io, transport.send_frame(Constants::TAG_DATA, response))

      # Read auth result
      encrypted_result = Framer.read_message(io)
      _, result_data = transport.recv_record(encrypted_result)
      success, message = Messages.read_auth_result(result_data)

      raise Error.new("Auth failed: #{message}") unless success

      Logger.debug("Client authentication successful")
    end

    # Server-side authentication. Returns the username on success.
    # key_resolver is called with the username and returns the authorized_keys path
    # to check. A nil path denies authentication.
    # Raises Error on auth failure.
    def self.server(
      transport : Transport::Session,
      io : IO,
      transcript : Bytes,
      key_resolver : Proc(String, String?),
    ) : String
      # Read auth request
      encrypted_request = Framer.read_message(io)
      _, request_data = transport.recv_record(encrypted_request)
      username, pubkey_str = Messages.read_auth_request(request_data)

      Logger.info("Auth attempt: user=#{username} key=#{pubkey_str[0..20]}...")

      # Parse the public key to get raw bytes
      begin
        pubkey = Age::PublicKey.new(pubkey_str)
        _, pub_bytes = Age::Bech32.decode(pubkey.value)
      rescue Age::Error
        send_auth_result(transport, io, false, "Invalid public key format")
        raise Error.new("Invalid public key format from #{username}")
      end

      # Check authorized_keys using the per-user path returned by the resolver
      path = key_resolver.call(username)
      if path.nil?
        send_auth_result(transport, io, false, "Authentication failed")
        raise Error.new("No authorized_keys path for #{username}")
      end
      unless AuthorizedKeys.authorized?(path, pubkey_str)
        send_auth_result(transport, io, false, "Authentication failed")
        raise Error.new("Unauthorized key for #{username}")
      end

      # Generate challenge, wrap it together with the transcript
      challenge = Random::Secure.random_bytes(Constants::CHALLENGE_SIZE)
      plaintext = Bytes.new(Constants::CHALLENGE_SIZE + Crypto::Transcript::DIGEST_SIZE)
      challenge.copy_to(plaintext[0, Constants::CHALLENGE_SIZE])
      transcript.copy_to(plaintext[Constants::CHALLENGE_SIZE, Crypto::Transcript::DIGEST_SIZE])
      ephemeral_pub, wrapped = Crypto::AuthWrap.wrap(plaintext, pub_bytes)

      # Send challenge
      challenge_msg = Messages.write_auth_challenge(challenge, ephemeral_pub, wrapped)
      Framer.write_frame(io, transport.send_frame(Constants::TAG_DATA, challenge_msg))

      # Read response
      encrypted_response = Framer.read_message(io)
      _, response_data = transport.recv_record(encrypted_response)
      response = Messages.read_auth_response(response_data)

      # Verify the proof matches this challenge and transcript
      if constant_time_eq(response, Crypto::Transcript.proof(challenge, transcript))
        send_auth_result(transport, io, true)
        Logger.info("Auth success: user=#{username}")
        username
      else
        send_auth_result(transport, io, false, "Authentication failed")
        raise Error.new("Challenge verification failed for #{username}")
      end
    end

    private def self.send_auth_result(transport, io, success, message = "")
      result = Messages.write_auth_result(success, message)
      Framer.write_frame(io, transport.send_frame(Constants::TAG_DATA, result))
    end

    private def self.constant_time_eq(a : Bytes, b : Bytes) : Bool
      return false if a.size != b.size
      diff = 0_u8
      a.size.times { |i| diff |= a[i] ^ b[i] }
      diff == 0
    end
  end
end
