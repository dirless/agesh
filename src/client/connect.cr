module AgeSh
  module Client
    # The client half of connection setup, shared by the shell client and the
    # copy tool: handshake, host key pinning, and the transcript both sides
    # authenticate over.
    module Connect
      # Longer than `Sanitize::MAX_LENGTH`, so that a long path is not clipped.
      LOG_LIMIT = 4096

      STRICT_ENV = "AGESH_STRICT_HOST_KEYS"

      # Whether the environment asks for strict host keys: "1", "true" or "yes".
      # The variable is how age-cp's tunnel, started by rsync, hears of it.
      def self.strict_from_env? : Bool
        {"1", "true", "yes"}.includes?(ENV[STRICT_ENV]?.try(&.downcase))
      end

      # Runs the handshake, refuses a host key that does not match the pin, and
      # records the key on first contact. Returns the transport session and the
      # transcript authentication is bound to.
      def self.establish(
        io : IO,
        host : String,
        port : Int32,
        known_hosts : KnownHosts,
        log : IO = STDERR,
        strict : Bool = false,
      ) : {Transport::Session, Bytes}
        expected = pinned_key(known_hosts, host, port)
        result = Handshake.client(io, expected)

        unless result.host_key_known?
          key = Handshake.host_key_string(result.host_pub)
          raise Error.new(unknown_host_message(host, port, key, known_hosts.path)) if strict
          known_hosts.record(host, port, key)
          log_first_contact(log, "#{host}:#{port}", known_hosts.path, key)
        end

        transcript = Crypto::Transcript.digest(result.client_pub, result.server_pub, result.host_pub, result.nonce)
        {result.transport, transcript}
      end

      # Strict mode ends here, before authentication: nothing was sent yet. The
      # key is printed so the user can compare it with the server's own output
      # over another channel before pinning it.
      private def self.unknown_host_message(host : String, port : Int32, key : String, path : String) : String
        label = Sanitize.text("#{host}:#{port}", LOG_LIMIT)
        "the host key of #{label} is not known and strict host key checking is on " \
        "(--strict-host-keys or #{STRICT_ENV}); the server presented #{Sanitize.text(key, LOG_LIMIT)}. " \
        "Compare it with the key the server printed at startup, then pin it by connecting once without " \
        "strict checking or by adding the line \"#{label} #{Sanitize.text(key, LOG_LIMIT)}\" to #{Sanitize.text(path, LOG_LIMIT)}"
      end

      # The key is printed so that it can be compared with the one the server
      # prints at startup. The host and path come from the command line or the
      # environment, so nothing is printed with its control characters.
      private def self.log_first_contact(log : IO, server : String, path : String, key : String) : Nil
        log.puts "Warning: permanently added the host key for #{Sanitize.text(server, LOG_LIMIT)} " \
                 "to #{Sanitize.text(path, LOG_LIMIT)}: #{Sanitize.text(key, LOG_LIMIT)}"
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
