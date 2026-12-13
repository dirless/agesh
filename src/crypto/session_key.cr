require "age-crystal"

module AgeSh
  module Crypto
    module SessionKey
      # transport_key = HKDF-SHA256(ikm = ss_ephemeral || ss_host, salt = h2,
      # info = V9_TRANSPORT_INFO, 32).
      #
      # The host secret is mixed in as well as proven explicitly, so a flaw in
      # the explicit host proof still leaves the two sides with mismatched
      # keys. A raw KEM secret is never used as a key.
      def self.derive_hybrid(ss_ephemeral : Bytes, ss_host : Bytes, h2 : Bytes) : Bytes
        raise Error.new("Ephemeral secret must be 32 bytes") unless ss_ephemeral.size == 32
        raise Error.new("Host secret must be 32 bytes") unless ss_host.size == 32
        raise Error.new("H2 must be 32 bytes") unless h2.size == 32

        ikm = Bytes.new(64)
        ss_ephemeral.copy_to(ikm)
        ss_host.copy_to(ikm + 32)
        begin
          Age::HKDF.sha256(ikm, h2, Constants::V9_TRANSPORT_INFO.to_slice, 32)
        ensure
          Age::Secure.zeroize(ikm)
        end
      end
    end
  end
end
