require "age-crystal"

module AgeSh
  # Check ~/.age/authorized_keys: one age1... public key per line.
  # Comments (#), blank lines, and inline comments (# after key) are supported.
  module AuthorizedKeys
    AGE_HRP = "age"
    # An age recipient encoding carries an X25519 public key.
    PUBLIC_KEY_BYTES = 32

    # Whether `pubkey_str` is authorized by the file at `path`. A missing or
    # unreadable file authorizes nobody.
    #
    # A line matches when it spells the key exactly (the fast path, and what
    # the client sends) or when it decodes to the same public-key bytes: age
    # keys are bech32, which is case-insensitive, so the same key may be
    # written in either case.
    def self.authorized?(path : String, pubkey_str : String) : Bool
      expected = decode_public_key(pubkey_str)

      File.each_line(path) do |line|
        key = key_on(line)
        next unless key

        return true if key == pubkey_str
        return true if expected && decode_public_key(key) == expected
      end
      false
    rescue File::NotFoundError | IO::Error
      false
    end

    # The key on one file line, or nil when the line carries no key.
    private def self.key_on(line : String) : String?
      line = line.strip
      return if line.empty? || line.starts_with?('#')

      if comment = line.index('#')
        line = line[0, comment].strip
      end
      line.empty? ? nil : line
    end

    # The public-key bytes `text` decodes to, or nil when it is not a
    # well-formed age public key.
    private def self.decode_public_key(text : String) : Bytes?
      hrp, bytes = Age::Bech32.decode(text.strip)
      return unless hrp == AGE_HRP && bytes.size == PUBLIC_KEY_BYTES
      bytes
    rescue Age::Error
      nil
    end
  end
end
