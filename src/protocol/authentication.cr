require "age-crystal"

module AgeSh
  # Challenge-response authentication using post-quantum AGE identity keys.
  #
  # The server seals a random challenge and the handshake transcript hash H2 to
  # the client's X-Wing public key (`Crypto::KemWrap`). The client opens it and
  # answers with an HMAC keyed by a key derived from the X-Wing shared secret,
  # which it can only compute with the secret key it claims. The challenge is
  # never sent in the clear, so the answer proves possession instead of echoing
  # public data, and both the sealed payload and the answer include H2, so a
  # relay that splices two handshakes together cannot pass.
  module Authentication
    # A refusal after a verified proof is sent at a multiple of this after the
    # proof, whichever of its causes it was: a missing user, a missing or refused
    # key file and an unlisted key take different times to find out, and the
    # difference would tell a peer with any throwaway key which accounts exist.
    REFUSAL_STEP = 300.milliseconds

    # The "Auth attempt" line is rate-limited per source: one line per source
    # per interval, with a count, so a flood of attempts from one address costs
    # one line while attempts from other sources are still logged. The caller
    # that serves connections hands every attempt the throttle of its listener.
    ATTEMPT_LOG = Server::LogThrottle.new(60.seconds)

    # A record that is not sealed under the data tag is refused: a peer must
    # not be able to slip a session-end, exit-code, rekey or undefined tag
    # into the authentication phase.
    private def self.check_data_tag(tag : UInt8) : Nil
      tag == Constants::TAG_DATA || raise Error.new("Auth failed: unexpected record tag 0x#{tag.to_s(16)}")
    end

    # Client-side authentication. Proves possession of the identity's secret
    # key. `transcript` is H2. The identity's expanded private key is wiped
    # once the challenge has been opened, whatever the outcome. Raises Error
    # on auth failure.
    def self.client(
      transport : Transport::Session,
      io : IO,
      transcript : Bytes,
      username : String,
      identity : Client::Identity,
    ) : Nil
      # Send auth request
      request = Messages.write_auth_request(username, identity.public_key)
      Framer.write_frame(io, transport.send_frame(Constants::TAG_DATA, request))

      # Read auth challenge (or rejection if key is unauthorized)
      encrypted_challenge = Framer.read_message(io, Messages::MAX_AUTH_CHALLENGE_FRAME)
      tag, challenge_data = transport.recv_record(encrypted_challenge)
      check_data_tag(tag)
      first = challenge_data[0]?
      raise Error.new("Auth failed: empty auth payload") unless first
      if first == Constants::MSG_AUTH_RESULT
        success, message, _confirmation = Messages.read_auth_result(challenge_data)
        raise Error.new("Auth failed: #{Sanitize.text(message)}") unless success
        raise Error.new("Auth failed: server sent a result instead of a challenge")
      elsif first != Constants::MSG_AUTH_CHALLENGE
        raise Error.new("Auth failed: unexpected message 0x#{first.to_s(16)} from server")
      end

      enc, sealed = Messages.read_auth_challenge(challenge_data)
      # The expanded private key has served its purpose once the challenge has
      # been opened: zeroize it so a core dump of the session does not carry
      # the long-term secret. Idempotent, so a caller that wipes too is safe.
      begin
        plaintext, proof_key, shared_secret = Crypto::KemWrap.open(
          enc, sealed, identity.private_key, identity.public_bytes, Crypto::KemWrap::AUTH)
      ensure
        identity.wipe
      end
      # Authentication does not use the shared secret.
      Age::Secure.zeroize(shared_secret)
      begin
        expected_size = Constants::CHALLENGE_SIZE + Crypto::Transcript::DIGEST_SIZE
        unless plaintext.size == expected_size
          raise Error.new("Auth failed: sealed payload is #{plaintext.size} bytes, expected #{expected_size}")
        end
        challenge = plaintext[0, Constants::CHALLENGE_SIZE]
        server_transcript = plaintext[Constants::CHALLENGE_SIZE, Crypto::Transcript::DIGEST_SIZE]

        # The sealed transcript proves the server saw the same handshake we did.
        unless Age::ConstantTime.eq(server_transcript, transcript)
          raise Error.new("Auth failed: transcript mismatch")
        end

        proof = Crypto::Transcript.auth_proof(proof_key, challenge, transcript)
        response = Messages.write_auth_response(proof)
        Age::Secure.zeroize(proof)
      ensure
        Age::Secure.zeroize(proof_key, plaintext)
      end
      Framer.write_frame(io, transport.send_frame(Constants::TAG_DATA, response))

      # Read auth result and verify the server's key confirmation
      encrypted_result = Framer.read_message(io, Messages::MAX_AUTH_RESULT_FRAME)
      tag, result_data = transport.recv_record(encrypted_result)
      check_data_tag(tag)
      success, message, confirmation = Messages.read_auth_result(result_data)
      raise Error.new("Auth failed: #{Sanitize.text(message)}") unless success
      expected_confirmation = Crypto::Transcript.confirmation(transport.recv, transcript)
      unless confirmation && Age::ConstantTime.eq(confirmation, expected_confirmation)
        raise Error.new("Auth failed: the server could not confirm the session keys")
      end

      # The confirmation verifies: the initial transport keys have served the
      # authentication records and nothing else must be sealed or opened under
      # them. Ratchet both directions now, wiping the confirmation keys; the
      # nonce counters keep counting. The server ratchets when its result goes
      # out, so the two ends stay in step.
      transport.ratchet_post_auth

      Logger.debug("Client authentication successful")
    end

    # Server-side authentication. Returns the username on success.
    # key_resolver is called with the username and returns the authorized_keys
    # path to check together with the uid that must own it, which is the uid the
    # session would run as. A nil result denies authentication.
    # `peer` is the client's address, quoted in the log lines.
    # `source` is the source key the attempt line is throttled under (the
    # listener's per-source key); it defaults to `peer`. `attempt_log` limits
    # how often an attempt from one source is logged.
    # Raises Error on auth failure.
    #
    # Every usable key is challenged, and authorization is only looked up once
    # the proof has verified. A peer without the secret key therefore sees the
    # same thing whether the key is listed, unlisted or the user does not exist,
    # so it cannot test which public keys an account accepts. The refusals that
    # follow a valid proof are also sent at a multiple of `refusal_step` after
    # the proof, so causes closer together than that step do not tell apart
    # either; which multiple the lookup fell into is still observable. A lookup
    # that fails or takes too long (`Server::Blocking::Failure`) is refused like
    # any of them.
    def self.server(
      transport : Transport::Session,
      io : IO,
      transcript : Bytes,
      key_resolver : Proc(String, {String, LibC::UidT}?),
      peer : String = "unknown",
      refusal_step : Time::Span = REFUSAL_STEP,
      attempt_log : Server::LogThrottle = ATTEMPT_LOG,
      source : String? = nil,
    ) : String
      # Read auth request
      encrypted_request = Framer.read_message(io, Messages::MAX_AUTH_REQUEST_FRAME)
      tag, request_data = transport.recv_record(encrypted_request)
      check_data_tag(tag)
      username, pubkey_str = begin
        Messages.read_auth_request(request_data)
      rescue ex : Error
        send_auth_result(transport, io, false, "Malformed authentication request")
        raise Error.new("Malformed auth request: #{ex.message}")
      end

      # A key that cannot be sealed to is refused here, on its own merits:
      # nothing about the user or authorized_keys has been looked at yet.
      pub_bytes = begin
        Crypto::PQKey.parse_public(pubkey_str)
      rescue ex : Error
        log_attempt(attempt_log, source, peer, "Auth attempt from #{Sanitize.text(peer)}: user=#{Sanitize.text(username)} key=#{Sanitize.text(pubkey_prefix(pubkey_str))}")
        send_auth_result(transport, io, false, "Invalid public key format")
        raise Error.new("Invalid public key from #{Sanitize.text(username)}: #{Sanitize.text(ex.message || "")}")
      end
      fingerprint = Crypto::PQKey.fingerprint(pub_bytes)
      log_attempt(attempt_log, source, peer, "Auth attempt from #{Sanitize.text(peer)}: user=#{Sanitize.text(username)} key=#{fingerprint}")

      # Generate the challenge and seal it together with H2. The shared secret
      # is not used by authentication; only the proof key is kept.
      challenge = Random::Secure.random_bytes(Constants::CHALLENGE_SIZE)
      plaintext = Bytes.new(Constants::CHALLENGE_SIZE + Crypto::Transcript::DIGEST_SIZE)
      challenge.copy_to(plaintext[0, Constants::CHALLENGE_SIZE])
      transcript.copy_to(plaintext[Constants::CHALLENGE_SIZE, Crypto::Transcript::DIGEST_SIZE])
      # A key with a valid encoding can still be refused by X-Wing itself (an
      # unreduced ML-KEM coefficient, a low-order X25519 half): that is the
      # same invalid key, answered the same way.
      enc, sealed, proof_key, shared_secret = begin
        Crypto::KemWrap.seal(plaintext, pub_bytes, Crypto::KemWrap::AUTH)
      rescue ex : Error
        Age::Secure.zeroize(challenge, plaintext)
        send_auth_result(transport, io, false, "Invalid public key format")
        raise Error.new("Invalid public key from #{Sanitize.text(username)}: #{Sanitize.text(ex.message || "")}")
      end
      Age::Secure.zeroize(shared_secret)

      # Send the challenge, then check the response, under one ensure: the
      # challenge itself only ever travels inside the wrap, and a peer that
      # resets the socket mid-send, or the pre-auth watchdog closing @socket,
      # unwinds the send here, so the challenge, its plaintext and the proof
      # key must not outlive the phase on that path either.
      verified = begin
        challenge_msg = Messages.write_auth_challenge(enc, sealed)
        Framer.write_frame(io, transport.send_frame(Constants::TAG_DATA, challenge_msg))

        encrypted_response = Framer.read_message(io, Messages::MAX_AUTH_RESPONSE_FRAME)
        tag, response_data = transport.recv_record(encrypted_response)
        check_data_tag(tag)
        response = Messages.read_auth_response(response_data)

        # Verify the proof is the MAC over this challenge and H2
        expected = Crypto::Transcript.auth_proof(proof_key, challenge, transcript)
        matched = Age::ConstantTime.eq(response, expected)
        Age::Secure.zeroize(expected)
        matched
      ensure
        Age::Secure.zeroize(proof_key, challenge, plaintext)
      end
      unless verified
        send_auth_result(transport, io, false, "Authentication failed")
        raise Error.new("Challenge verification failed for #{Sanitize.text(username)}")
      end

      # Check authorized_keys using the per-user path and uid from the resolver.
      # The lookups behind it can block, so they run on helper threads and a
      # failure of one is a refusal.
      verified_at = Time.instant
      closed = -> { io.closed? }
      reason = begin
        if target = key_resolver.call(username)
          path, target_uid = target
          local = Server::LocalAccounts.passwd.matches?(username, target_uid)
          "Unauthorized key for #{Sanitize.text(username)}" unless AuthorizedKeys.authorized?(path, pubkey_str, target_uid, closed, local: local)
        else
          "No authorized_keys path for #{Sanitize.text(username)}"
        end
      rescue ex : Server::Blocking::Failure
        "Lookup for #{Sanitize.text(username)} failed: #{ex.message}"
      end
      if reason
        # The wait is on this fiber and ends with the connection, so a deadline
        # or an eviction that closes the socket still frees the slot.
        Server::Blocking.nap(refusal_delay(Time.instant - verified_at, refusal_step), closed)
        send_auth_result(transport, io, false, "Authentication failed")
        raise Error.new(reason)
      end

      confirmation = Crypto::Transcript.confirmation(transport.send, transcript)
      send_auth_result(transport, io, true, confirmation: confirmation)
      # The result above is the last record under the initial keys. The client
      # ratchets its directions once it verifies the confirmation, and this end
      # does the same now, so neither end seals or opens another record under
      # them. The nonce counters keep counting.
      transport.ratchet_post_auth
      Logger.info("Auth success from #{Sanitize.text(peer)}: user=#{Sanitize.text(username)} key=#{fingerprint}")
      username
    end

    # How long after the proof the refusal goes out: the first multiple of
    # `step` that the work has not already passed.
    def self.refusal_delay(elapsed : Time::Span, step : Time::Span) : Time::Span
      steps = (elapsed.total_nanoseconds / step.total_nanoseconds).ceil.to_i
      step * {steps, 1}.max - elapsed
    end

    # A key is public, but it still ends up in a log line, so only a short
    # prefix is quoted and a short one does not raise.
    private def self.pubkey_prefix(pubkey : String) : String
      pubkey.size > 20 ? "#{pubkey[0, 20]}..." : pubkey
    end

    # One "Auth attempt" line per source per interval: `attempt_log` says
    # whether it may be written now, and the line that gets through carries how
    # many were swallowed since. The key is the source when the caller knows it,
    # the peer address otherwise.
    private def self.log_attempt(
      attempt_log : Server::LogThrottle,
      source : String?,
      peer : String,
      message : String,
    ) : Nil
      if line = attempt_log.line("auth-attempt:#{source || peer}", message)
        Logger.info(line)
      end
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
