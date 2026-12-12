require "age-crystal"

module AgeSh
  # Establishes the encrypted channel and authenticates both ends of it.
  #
  # The ephemeral X25519 exchange alone is anonymous: whoever terminates it can
  # read everything sent afterwards. So the server also announces its long-term
  # host key, and then has to prove it holds the matching secret: the client wraps
  # a challenge to that key, bound to this exact handshake, and the server answers
  # with a MAC keyed by the wrap's shared secret.
  # The client pins the host key (see `Client::KnownHosts`) and refuses a
  # connection whose host key changed.
  module Handshake
    # What the client learned. `host_key_known` is false when this was the first
    # contact and the caller still has to record the key.
    struct ClientResult
      getter client_pub : Bytes
      getter server_pub : Bytes
      getter host_pub : Bytes
      getter? host_key_known : Bool
      getter nonce : Bytes
      getter transport : Transport::Session

      def initialize(@client_pub, @server_pub, @host_pub, @host_key_known, @nonce, @transport)
      end
    end

    struct ServerResult
      getter client_pub : Bytes
      getter server_pub : Bytes
      getter nonce : Bytes
      getter transport : Transport::Session

      def initialize(@client_pub, @server_pub, @nonce, @transport)
      end
    end

    # The host key as the "age1..." string used in known_hosts and error lines.
    def self.host_key_string(public_bytes : Bytes) : String
      Age::Bech32.encode("age", public_bytes)
    end

    # The value wrapped to the host key, and MACed back by the server:
    # label || client_nonce || client_ephemeral_pub || server_ephemeral_pub || host_pub.
    #
    # Naming both ephemeral keys is what defeats a relay: a server on a spliced
    # leg derives a different pair and rejects the challenge instead of
    # answering it.
    def self.host_material(nonce : Bytes, client_pub : Bytes, server_pub : Bytes, host_pub : Bytes) : Bytes
      io = IO::Memory.new(Constants::HOST_MATERIAL_INFO.bytesize + Constants::HOST_MATERIAL_SIZE)
      io.write(Constants::HOST_MATERIAL_INFO.to_slice)
      io.write(nonce)
      io.write(client_pub)
      io.write(server_pub)
      io.write(host_pub)
      io.to_slice
    end

    # Perform the client-side handshake.
    #
    # `expected_host_pub` is the pinned host key for this server, or nil on first
    # contact. A pinned key that the server does not match aborts before the
    # client reveals its username or anything else.
    def self.client(io : IO, expected_host_pub : Bytes?) : ClientResult
      Framer.write_message(io, Messages.write_version)

      version = Messages.read_version(Framer.read_message(io))
      raise Error.new("Unsupported server version: #{version}") unless version == Constants::PROTOCOL_VERSION

      ephem_priv, ephem_pub = Age::X25519.generate_keypair
      nonce = Random::Secure.random_bytes(Constants::NONCE_SIZE)
      Framer.write_message(io, Messages.write_key_exchange(ephem_pub, nonce))

      server_pub, host_pub = Messages.read_host_key(Framer.read_message(io))

      host_key_known = false
      if expected = expected_host_pub
        unless Age::ConstantTime.eq(expected, host_pub)
          raise Error.new(
            "Host key mismatch for this server: expected #{host_key_string(expected)}, " \
            "got #{host_key_string(host_pub)}. This can mean a man-in-the-middle attack; " \
            "remove the stale entry from known_hosts only if the server key really changed.")
        end
        host_key_known = true
      end

      material = host_material(nonce, ephem_pub, server_pub, host_pub)
      wrap_ephem, wrapped, wrap_secret = Crypto::AuthWrap.wrap_with_shared(material, host_pub, Constants::HOST_WRAP_INFO)
      Framer.write_message(io, Messages.write_host_challenge(wrap_ephem, wrapped))

      proof = Messages.read_host_confirm(Framer.read_message(io))
      unless Age::ConstantTime.eq(proof, Crypto::Transcript.host_proof(wrap_secret, material))
        raise Error.new("Host key confirmation failed: the server does not hold the host secret key")
      end

      shared_secret = shared_secret(ephem_priv, server_pub)
      transport_key = Crypto::SessionKey.derive(shared_secret, ephem_pub, server_pub)
      Age::Secure.zeroize(shared_secret, ephem_priv, wrap_secret)
      transport = Transport::Session.new(transport_key, Transport::Role::Client)

      Logger.debug("Client handshake complete: host key #{host_key_string(host_pub)}")
      ClientResult.new(ephem_pub, server_pub, host_pub, host_key_known, nonce, transport)
    end

    # Perform the server-side handshake. `host_key` is the server's long-term
    # identity; its secret half is only ever used to unwrap the client's
    # challenge.
    def self.server(io : IO, host_key : Server::HostKey::Key) : ServerResult
      version = Messages.read_version(Framer.read_message(io))
      raise Error.new("Unsupported client version: #{version}") unless version == Constants::PROTOCOL_VERSION
      Framer.write_message(io, Messages.write_version)

      client_pub, nonce = Messages.read_key_exchange(Framer.read_message(io))

      ephem_priv, ephem_pub = Age::X25519.generate_keypair
      Framer.write_message(io, Messages.write_host_key(ephem_pub, host_key.public_bytes))

      wrap_ephem, wrapped = Messages.read_host_challenge(Framer.read_message(io))
      expected = host_material(nonce, client_pub, ephem_pub, host_key.public_bytes)
      opened, wrap_secret = begin
        Crypto::AuthWrap.unwrap_with_shared(wrap_ephem, wrapped, host_key.secret_bytes, host_key.public_bytes, Constants::HOST_WRAP_INFO)
      rescue ex : Error
        raise Error.new("Host key challenge could not be unwrapped: #{ex.message}")
      end
      unless Age::ConstantTime.eq(opened, expected)
        raise Error.new("Host key challenge is not bound to this handshake")
      end
      Framer.write_message(io, Messages.write_host_confirm(Crypto::Transcript.host_proof(wrap_secret, expected)))

      shared_secret = shared_secret(ephem_priv, client_pub)
      transport_key = Crypto::SessionKey.derive(shared_secret, client_pub, ephem_pub)
      Age::Secure.zeroize(shared_secret, ephem_priv, wrap_secret)
      transport = Transport::Session.new(transport_key, Transport::Role::Server)

      Logger.debug("Server handshake complete")
      ServerResult.new(client_pub, ephem_pub, nonce, transport)
    end

    # A peer's ephemeral key can be a low-order point, which the shard rejects
    # by raising its own Age::Error. That is a hostile handshake value rather
    # than an internal bug, so it becomes this project's error and a caller
    # reports one clean protocol failure instead of a backtrace.
    private def self.shared_secret(private_key : Bytes, peer_public : Bytes) : Bytes
      Age::X25519.shared_secret(private_key, peer_public)
    rescue ex : Age::Error
      raise Error.new("X25519 key exchange rejected: #{ex.message}")
    end
  end
end
