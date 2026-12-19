require "age-crystal"

module AgeSh
  # Establishes the encrypted channel and authenticates the server's end of it.
  #
  # Protocol version 10 is post-quantum only. The client sends a fresh ephemeral
  # X-Wing key, the server encapsulates to it and announces its long-term X-Wing
  # host key, and the client then seals H1 (a hash of everything exchanged so
  # far) to that host key. Only the holder of the host secret key can open it
  # and answer with a MAC under a key derived from the same secret. The client
  # pins the host key (see `Client::KnownHosts`) and refuses a connection
  # whose host key changed. The transport key mixes in both KEM secrets and H2,
  # the hash of the whole handshake, which authentication is bound to.
  module Handshake
    # What the client learned. `host_key_known` is false when this was the first
    # contact and the caller still has to record the key. `transcript` is H2.
    struct ClientResult
      getter host_pub : Bytes
      getter? host_key_known : Bool
      getter transcript : Bytes
      getter transport : Transport::Session

      def initialize(@host_pub, @host_key_known, @transcript, @transport)
      end
    end

    # `transcript` is H2.
    struct ServerResult
      getter transcript : Bytes
      getter transport : Transport::Session

      def initialize(@transcript, @transport)
      end
    end

    # The host key as the "age1pq1..." string used in known_hosts.
    def self.host_key_string(public_bytes : Bytes) : String
      Crypto::PQKey.public_key_string(public_bytes)
    end

    # Perform the client-side handshake.
    #
    # `expected_host_pub` is the pinned host key for this server, or nil on first
    # contact. A pinned key that the server does not match aborts before the
    # client reveals its username or anything else.
    def self.client(io : IO, expected_host_pub : Bytes?) : ClientResult
      Framer.write_message(io, Messages.write_version)

      answer = begin
        Framer.read_message(io, Messages::VERSION_SIZE)
      rescue ex : Error
        # Releases up to 0.7.0 hang up on a version they do not speak.
        raise Error.new("No answer to the version exchange (#{ex.message}): the server may speak another protocol version " \
                        "than #{Constants::PROTOCOL_VERSION}, or be refusing connections from this address")
      end
      version = Messages.read_version(answer)
      unless version == Constants::PROTOCOL_VERSION
        raise Error.new("Unsupported server version: #{version} (this client speaks #{Constants::PROTOCOL_VERSION}; both ends need the same release)")
      end

      ss_e, ek, nonce, ct, host_pub, host_key_known = client_exchange(io, expected_host_pub)

      h2, transport = begin
        h1 = Crypto::Transcript.relay_binding(nonce, ek, ct, host_pub)
        enc, sealed, proof_key, ss_h = Crypto::KemWrap.seal(h1, host_pub, Crypto::KemWrap::HOST)
        begin
          Framer.write_message(io, Messages.write_host_challenge(enc, sealed))

          proof = Messages.read_host_confirm(Framer.read_message(io, Messages::HOST_CONFIRM_SIZE))
          unless Age::ConstantTime.eq(proof, Crypto::Transcript.host_proof(proof_key, h1))
            raise Error.new("Host key confirmation failed: the server does not hold the host secret key")
          end

          h2 = Crypto::Transcript.session_hash(h1, enc, sealed, proof)
          {h2, build_transport(ss_e, ss_h, h2, Transport::Role::Client)}
        ensure
          Age::Secure.zeroize(proof_key, ss_h)
        end
      ensure
        Age::Secure.zeroize(ss_e)
      end

      Logger.debug("Client handshake complete: host key #{Crypto::PQKey.fingerprint(host_pub)}")
      ClientResult.new(host_pub, host_key_known, h2, transport)
    end

    # The first half of the client handshake: the ephemeral exchange and the
    # host key pin check. Returns `{ss_e, ek, nonce, ct, host_pub, known}`.
    private def self.client_exchange(io : IO, expected_host_pub : Bytes?) : {Bytes, Bytes, Bytes, Bytes, Bytes, Bool}
      seed = Random::Secure.random_bytes(Crypto::PQKey::SECRET_KEY_SIZE)
      ephemeral = begin
        Crypto::PQKey.expand(seed)
      ensure
        Age::Secure.zeroize(seed)
      end

      begin
        ek = ephemeral.public_key
        nonce = Random::Secure.random_bytes(Constants::NONCE_SIZE)
        Framer.write_message(io, Messages.write_key_exchange(ek, nonce))

        ct, host_pub = Messages.read_host_key(Framer.read_message(io, Messages::HOST_KEY_SIZE))

        known = false
        if expected = expected_host_pub
          # The full key is compared; fingerprints are only shown.
          unless Age::ConstantTime.eq(expected, host_pub)
            raise Error.new(
              "Host key mismatch for this server: expected #{Crypto::PQKey.fingerprint(expected)}, " \
              "got #{Crypto::PQKey.fingerprint(host_pub)}. This can mean a man-in-the-middle attack; " \
              "remove the stale entry from known_hosts only if the server key really changed.")
          end
          known = true
        end

        {Crypto::PQKey.decap(ephemeral, ct), ek, nonce, ct, host_pub, known}
      ensure
        # Forward secrecy: the ephemeral secret is gone as soon as it is used,
        # and on every error path too.
        ephemeral.wipe
      end
    end

    # Perform the server-side handshake. `host_key` is the server's long-term
    # identity; its secret half is only ever used to open the client's
    # challenge.
    def self.server(io : IO, host_key : Server::HostKey::Key) : ServerResult
      version = Messages.read_version(Framer.read_message(io, Messages::VERSION_SIZE))
      # Answered before it is refused, so that the client can tell its user which
      # version it met instead of reporting a connection that just closed.
      Framer.write_message(io, Messages.write_version)
      raise Error.new("Unsupported client version: #{version}") unless version == Constants::PROTOCOL_VERSION

      ek, nonce = Messages.read_key_exchange(Framer.read_message(io, Messages::KEY_EXCHANGE_SIZE))

      ss_e, ct = Crypto::PQKey.encap(ek)
      h2, transport = begin
        host_pk = host_key.public_bytes
        Framer.write_message(io, Messages.write_host_key(ct, host_pk))

        enc, sealed = Messages.read_host_challenge(Framer.read_message(io, Messages::HOST_CHALLENGE_SIZE))
        h1 = Crypto::Transcript.relay_binding(nonce, ek, ct, host_pk)
        plaintext, proof_key, ss_h = begin
          Crypto::KemWrap.open(enc, sealed, host_key.private_key, host_pk, Crypto::KemWrap::HOST)
        rescue ex : Error
          raise Error.new("Host key challenge could not be opened: #{ex.message}")
        end
        begin
          # Answer only a challenge that is bound to this very handshake.
          unless Age::ConstantTime.eq(plaintext, h1)
            raise Error.new("Host key challenge is not bound to this handshake")
          end
          proof = Crypto::Transcript.host_proof(proof_key, h1)
          Framer.write_message(io, Messages.write_host_confirm(proof))

          h2 = Crypto::Transcript.session_hash(h1, enc, sealed, proof)
          {h2, build_transport(ss_e, ss_h, h2, Transport::Role::Server)}
        ensure
          Age::Secure.zeroize(plaintext, proof_key, ss_h)
        end
      ensure
        Age::Secure.zeroize(ss_e)
      end

      Logger.debug("Server handshake complete")
      ServerResult.new(h2, transport)
    end

    # transport_key = HKDF(ss_e || ss_h, salt = H2). The key is wiped once the
    # session has derived its directional keys.
    private def self.build_transport(ss_e : Bytes, ss_h : Bytes, h2 : Bytes, role : Transport::Role) : Transport::Session
      key = Crypto::SessionKey.derive_hybrid(ss_e, ss_h, h2)
      begin
        Transport::Session.new(key, role)
      ensure
        Age::Secure.zeroize(key)
      end
    end
  end
end
