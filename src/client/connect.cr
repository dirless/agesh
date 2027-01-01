module AgeSh
  module Client
    # The client half of connection setup, shared by the shell client and the
    # copy tool: handshake, host key pinning, and the transcript both sides
    # authenticate over.
    module Connect
      # Longer than `Sanitize::MAX_LENGTH`, so that a long path is not clipped.
      LOG_LIMIT = 4096

      STRICT_ENV = "AGESH_STRICT_HOST_KEYS"

      # The values that leave strict checking off, besides an unset variable.
      STRICT_OFF = {"", "0", "false", "no", "off"}

      # Whether the environment asks for strict host keys. Anything set that does
      # not plainly say "off" turns it on, so "on" or a typo fails safe. The
      # variable is how age-cp's tunnel, started by rsync, hears of it.
      def self.strict_from_env? : Bool
        value = ENV[STRICT_ENV]?
        !value.nil? && !STRICT_OFF.includes?(value.strip.downcase)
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
          fingerprint = Crypto::PQKey.fingerprint(result.host_pub)
          raise Error.new(unknown_host_message(host, port, fingerprint)) if strict
          known_hosts.record(host, port, Handshake.host_key_string(result.host_pub))
          log_first_contact(log, "#{host}:#{port}", known_hosts.path, fingerprint)
        end

        {result.transport, result.transcript}
      end

      # Strict mode ends here, before authentication: the handshake has run
      # (version, ephemeral key, nonce and the H1 host challenge were sent),
      # but the username and the identity have not. The fingerprint is printed
      # so the user can compare it with the one the server printed at startup
      # over another channel before pinning it. It is display only; the pin
      # itself is the full public key.
      private def self.unknown_host_message(host : String, port : Int32, fingerprint : String) : String
        label = Sanitize.text("#{host}:#{port}", LOG_LIMIT)
        "the host key of #{label} is not known and strict host key checking is on " \
        "(--strict-host-keys or #{STRICT_ENV}); the server presented the key with fingerprint " \
        "#{Sanitize.text(fingerprint, LOG_LIMIT)}. Compare it with the fingerprint the server printed " \
        "at startup, then pin the key by connecting once without strict checking"
      end

      # The fingerprint is printed so that it can be compared with the one the
      # server prints at startup. The host and path come from the command line or
      # the environment, so nothing is printed with its control characters.
      private def self.log_first_contact(log : IO, server : String, path : String, fingerprint : String) : Nil
        log.puts "Warning: permanently added the host key for #{Sanitize.text(server, LOG_LIMIT)} " \
                 "to #{Sanitize.text(path, LOG_LIMIT)}: #{Sanitize.text(fingerprint, LOG_LIMIT)}"
      end

      # The pinned host key for this server, as raw X-Wing public key bytes, or
      # nil when the server has never been seen. A malformed entry is an error
      # rather than a silent first contact, because ignoring it would drop the
      # pin. So is a classical entry: the server now has a post-quantum key.
      private def self.pinned_key(known_hosts : KnownHosts, host : String, port : Int32) : Bytes?
        pinned = known_hosts.lookup(host, port)
        return unless pinned
        begin
          Crypto::PQKey.parse_public(pinned)
        rescue ex : Error
          label = Sanitize.text("#{host}:#{port}", LOG_LIMIT)
          raise Error.new(
            "the known_hosts entry for #{label} is not a post-quantum host key (#{Sanitize.text(ex.message || "invalid", LOG_LIMIT)}); " \
            "the server now has a post-quantum host key, so remove that stale line from " \
            "#{Sanitize.text(known_hosts.path, LOG_LIMIT)} and connect again")
        end
      end
    end
  end
end
