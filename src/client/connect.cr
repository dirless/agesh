module AgeSh
  module Client
    # The client half of connection setup, shared by the shell client and the
    # copy tool: handshake, host key pinning, and the transcript both sides
    # authenticate over.
    module Connect
      # Runs the handshake, refuses a host key that does not match the pin, and
      # records the key on first contact. Returns the transport session and the
      # transcript authentication is bound to.
      def self.establish(
        io : IO,
        host : String,
        port : Int32,
        known_hosts : KnownHosts,
        log : IO = STDERR,
      ) : {Transport::Session, Bytes}
        expected = pinned_key(known_hosts, host, port)
        result = Handshake.client(io, expected)

        unless result.host_key_known?
          known_hosts.record(host, port, Handshake.host_key_string(result.host_pub))
          log.puts "Warning: permanently added the host key for #{host}:#{port} to #{known_hosts.path}"
        end

        transcript = Crypto::Transcript.digest(result.client_pub, result.server_pub, result.host_pub, result.nonce)
        {result.transport, transcript}
      end

      # The pinned host key for this server, as raw X25519 bytes, or nil when the
      # server has never been seen. A malformed entry is an error rather than a
      # silent first contact, because ignoring it would drop the pin.
      private def self.pinned_key(known_hosts : KnownHosts, host : String, port : Int32) : Bytes?
        pinned = known_hosts.lookup(host, port)
        return unless pinned
        begin
          _, bytes = Age::Bech32.decode(pinned)
          unless bytes.size == Constants::KEY_SIZE
            raise Error.new("known_hosts entry for #{host}:#{port} decodes to #{bytes.size} bytes, expected #{Constants::KEY_SIZE}")
          end
          bytes
        rescue ex : Age::Error
          raise Error.new("known_hosts entry for #{host}:#{port} is not a valid AGE key: #{ex.message}")
        end
      end
    end
  end
end
