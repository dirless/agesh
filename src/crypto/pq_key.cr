require "base64"

module AgeSh
  module Crypto
    # Post-quantum identity keys: the ML-KEM-768 + X25519 hybrid (X-Wing), in the
    # same `age1pq1...` / `AGE-SECRET-KEY-PQ-1...` encodings that age uses.
    # Classical X25519 age keys are refused with an explicit message.
    module PQKey
      PUBLIC_HRP    = "age1pq"
      SECRET_HRP    = "age-secret-key-pq-"
      SECRET_PREFIX = "AGE-SECRET-KEY-PQ-"
      # The prefix of a classical X25519 secret key, recognised only to refuse it.
      CLASSICAL_SECRET_PREFIX = "AGE-SECRET-KEY-1"
      PUBLIC_KEY_SIZE         = 1216
      SECRET_KEY_SIZE         =   32
      CIPHERTEXT_SIZE         = 1120
      SHARED_SECRET_SIZE      =   32
      # Exact encoded lengths: HRP + "1" + data characters + 6 checksum
      # characters. They double as the `max_length` bound handed to the
      # decoder, so an over-long string is refused before any decoding work
      # runs (age-crystal 0.9.1 bounds parsing this way).
      MAX_PUBLIC_KEY_CHARS = Age::Bech32.encoded_length(PUBLIC_HRP, PUBLIC_KEY_SIZE)
      MAX_SECRET_KEY_CHARS = Age::Bech32.encoded_length(SECRET_HRP, SECRET_KEY_SIZE)

      REJECTED = "X-Wing key exchange rejected"

      # Returns `{secret_key_string, public_key_string}` for a fresh identity.
      def self.generate : {String, String}
        seed = Random::Secure.random_bytes(SECRET_KEY_SIZE)
        begin
          secret = Age::Bech32.encode(SECRET_HRP, seed).upcase
          public = public_key_string(Age::HPKE::XWingSuite.public_key(seed))
          {secret, public}
        rescue Age::Error
          raise AgeSh::Error.new("Key generation failed")
        ensure
          Age::Secure.zeroize(seed)
        end
      end

      # Parses an `age1pq1...` public key into its 1216 raw bytes.
      def self.parse_public(text : String) : Bytes
        text = text.strip
        if text.size > MAX_PUBLIC_KEY_CHARS
          raise AgeSh::Error.new("Public key is too long (an age1pq key is #{MAX_PUBLIC_KEY_CHARS} characters)")
        end
        hrp, bytes = begin
          Age::Bech32.decode(text, max_length: MAX_PUBLIC_KEY_CHARS)
        rescue ex : Age::Error
          raise AgeSh::Error.new("Invalid public key: #{ex.message}")
        end
        if hrp == "age"
          raise AgeSh::Error.new("Classical X25519 age keys are not supported; an age1pq (post-quantum) public key is required")
        end
        raise AgeSh::Error.new("Invalid public key: expected an #{PUBLIC_HRP} key") unless hrp == PUBLIC_HRP
        raise AgeSh::Error.new("Invalid public key: wrong length") unless bytes.size == PUBLIC_KEY_SIZE
        bytes
      end

      # Parses an `AGE-SECRET-KEY-PQ-1...` secret key into its 32-byte seed.
      # The key text never appears in an error message.
      def self.parse_secret(text : String) : Bytes
        text = text.strip.upcase
        if text.size > MAX_SECRET_KEY_CHARS
          raise AgeSh::Error.new("Invalid secret key: too long")
        end
        hrp, bytes = begin
          Age::Bech32.decode(text, max_length: MAX_SECRET_KEY_CHARS)
        rescue Age::Error
          # The decoder's message can quote a character of the input, and the
          # input is a secret, so it is not passed on.
          raise AgeSh::Error.new("Invalid secret key: not a valid bech32 string")
        end
        if hrp == "age-secret-key-"
          Age::Secure.zeroize(bytes)
          raise AgeSh::Error.new("Classical X25519 age keys are not supported; an AGE-SECRET-KEY-PQ key is required")
        end
        unless hrp == SECRET_HRP && bytes.size == SECRET_KEY_SIZE
          Age::Secure.zeroize(bytes)
          raise AgeSh::Error.new("Invalid secret key: expected an #{SECRET_PREFIX}1... key")
        end
        bytes
      end

      # The first post-quantum secret key line of a key file. Blank and comment
      # lines (as `age-keygen` writes them) are skipped, and a classical line
      # does not hide a later post-quantum one. A file with only classical keys
      # is refused by name, with `advice` on what to do about it. `what` names
      # the file's role ("host key", "identity") for the messages.
      def self.secret_key_line(contents : String, what : String, path : String, advice : String) : String
        candidates = contents.lines.map(&.strip).reject { |line| line.empty? || line.starts_with?('#') }
        if line = candidates.find(&.upcase.starts_with?(SECRET_PREFIX))
          return line
        end
        if candidates.any?(&.upcase.starts_with?(CLASSICAL_SECRET_PREFIX))
          raise AgeSh::Error.new("#{what} #{path} is a classical X25519 key, which is no longer supported. #{advice}")
        end
        raise AgeSh::Error.new("no AGE post-quantum secret key in #{what} file #{path}")
      end

      def self.public_key_string(bytes : Bytes) : String
        raise AgeSh::Error.new("Invalid public key: wrong length") unless bytes.size == PUBLIC_KEY_SIZE
        Age::Bech32.encode(PUBLIC_HRP, bytes)
      rescue ex : Age::Error
        raise AgeSh::Error.new("Invalid public key: #{ex.message}")
      end

      def self.public_from_secret(seed : Bytes) : Bytes
        raise AgeSh::Error.new("Invalid secret key: wrong length") unless seed.size == SECRET_KEY_SIZE
        Age::HPKE::XWingSuite.public_key(seed)
      rescue ex : Age::Error
        raise AgeSh::Error.new("Invalid secret key: #{ex.message}")
      end

      # Short display fingerprint ("SHA256:" and unpadded base64, like OpenSSH).
      # For display only: it must never be compared to make a trust decision.
      def self.fingerprint(public_bytes : Bytes) : String
        digest = Age::SHA256.digest(public_bytes)
        "SHA256:" + Base64.strict_encode(digest).rstrip('=')
      end

      # Returns `{shared_secret, ciphertext}`. Every failure gives the same error.
      def self.encap(recipient : Bytes) : {Bytes, Bytes}
        raise AgeSh::Error.new(REJECTED) unless recipient.size == PUBLIC_KEY_SIZE
        Age::HPKE::XWingSuite.encap(recipient)
      rescue Age::Error
        raise AgeSh::Error.new(REJECTED)
      end

      def self.decap(key : Age::HPKE::XWingSuite::PrivateKey, ciphertext : Bytes) : Bytes
        raise AgeSh::Error.new(REJECTED) unless ciphertext.size == CIPHERTEXT_SIZE
        key.decap(ciphertext)
      rescue Age::Error
        raise AgeSh::Error.new(REJECTED)
      end

      def self.expand(seed : Bytes) : Age::HPKE::XWingSuite::PrivateKey
        raise AgeSh::Error.new("Invalid secret key: wrong length") unless seed.size == SECRET_KEY_SIZE
        Age::HPKE::XWingSuite::PrivateKey.new(seed)
      rescue ex : Age::Error
        raise AgeSh::Error.new("Invalid secret key: #{ex.message}")
      end
    end
  end
end
