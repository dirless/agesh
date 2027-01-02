module AgeSh
  module Constants
    VERSION          = "0.8.2"
    PROTOCOL_VERSION = 12_u8
    DEFAULT_PORT     =  2202

    # Message types
    MSG_VERSION        = 0x01_u8
    MSG_KEY_EXCHANGE   = 0x10_u8
    MSG_HOST_KEY       = 0x11_u8
    MSG_HOST_CHALLENGE = 0x12_u8
    MSG_HOST_CONFIRM   = 0x13_u8
    MSG_AUTH_REQUEST   = 0x20_u8
    MSG_AUTH_CHALLENGE = 0x21_u8
    MSG_AUTH_RESPONSE  = 0x22_u8
    MSG_AUTH_RESULT    = 0x23_u8
    MSG_SESSION_SETUP  = 0x30_u8
    MSG_SESSION_READY  = 0x31_u8
    MSG_EXEC_SETUP     = 0x32_u8

    # Data channel tags
    TAG_DATA          = 0x00_u8
    TAG_WINDOW_RESIZE = 0x01_u8
    TAG_STDERR        = 0x02_u8
    TAG_EXIT_CODE     = 0x03_u8
    # A padded record wraps one inner record of a PTY session; TAG_CHAFF is an
    # inner tag only, carried by a padded record and dropped by the receiver.
    TAG_PADDED = 0x04_u8
    TAG_CHAFF  = 0x05_u8
    # Fresh key material inside a running session (see Rekey). Always inner tags
    # of a padded record, and legal only on the data channel.
    TAG_REKEY_REQUEST = 0x06_u8
    TAG_REKEY_REPLY   = 0x07_u8
    TAG_REKEY_DONE    = 0x08_u8
    TAG_SESSION_END   = 0xFF_u8

    # Transport
    # MAX_RECORD_SIZE is the max size of an *encrypted* wire frame. Encryption adds
    # RECORD_OVERHEAD bytes (1-byte channel tag + 16-byte Poly1305 tag) to the
    # plaintext, so plaintext payloads must be read in chunks of at most
    # MAX_PAYLOAD_SIZE — otherwise the encrypted frame exceeds MAX_RECORD_SIZE and
    # the receiver drops it as oversized, truncating the stream.
    MAX_RECORD_SIZE  = 64 * 1024
    RECORD_OVERHEAD  = 17
    MAX_PAYLOAD_SIZE = MAX_RECORD_SIZE - RECORD_OVERHEAD
    CHALLENGE_SIZE   = 32

    # Padded records: the whole plaintext is one of these sizes. The layout is
    # [TAG_PADDED][u16 BE payload length][inner tag][payload][zeros], so a
    # payload fits a bucket when payload.size + PADDED_HEADER_SIZE <= bucket.
    # PAD_BUCKETS is what shell sessions send. Command sessions (age-cp) move
    # bulk data, so their last, short record of a burst can be larger than 4 KiB
    # and gets buckets up to a whole record: EXEC_PAD_BUCKETS. Above 4 KiB they
    # go in steps of 4 KiB rather than doubling, because many records of a bulk
    # copy are not full either: doubling made a large rsync upload a third
    # bigger. Each is a multiple of 4096 plus the header, so that a write of a
    # whole number of pages, the most common size, costs nothing.
    #
    # The receiver accepts the union, which is EXEC_PAD_BUCKETS because it
    # contains the others. The last bucket is the largest plaintext that seals
    # into a MAX_RECORD_SIZE frame. A payload of more than that bucket minus the
    # header (the 3 largest sizes) fits no bucket and goes out plain.
    PAD_BUCKETS      = {128, 256, 512, 1024, 2048, 4096}
    EXEC_PAD_BUCKETS = {128, 256, 512, 1024, 2048, 4096, 4100, 8196, 12292, 16388, 20484, 24580, 28676, 32772,
                        36868, 40964, 45060, 49156, 53252, 57348, 61444, MAX_PAYLOAD_SIZE + 1}
    PADDED_HEADER_SIZE = 4

    # Each direction replaces its key after this many records.
    RATCHET_INTERVAL = 32

    # The client nonce makes each host key challenge fresh; H1 binds it to the
    # ephemeral exchange and the host key, so a proof cannot be relayed onto
    # another handshake.
    NONCE_SIZE = 32

    # Every label lives in one namespace, distinct from each other and from
    # age's "age-encryption.org/..." labels.
    H1_INFO             = "age-terminal.org/v12/relay-binding"
    H2_INFO             = "age-terminal.org/v12/transcript"
    TRANSPORT_INFO      = "age-terminal.org/v12/transport"
    HOST_WRAP_KEY_INFO  = "age-terminal.org/v12/host-wrap-key"
    HOST_PROOF_KEY_INFO = "age-terminal.org/v12/host-proof-key"
    AUTH_WRAP_KEY_INFO  = "age-terminal.org/v12/auth-wrap-key"
    AUTH_PROOF_KEY_INFO = "age-terminal.org/v12/auth-proof-key"
    AUTH_PROOF_INFO     = "age-terminal.org/v12/auth-proof"
    KEY_CONFIRM_INFO    = "age-terminal.org/v12/key-confirm"
    SEND_INFO           = "age-terminal.org/v12/send"
    RECV_INFO           = "age-terminal.org/v12/recv"
    CONFIRM_KEY_INFO    = "age-terminal.org/v12/confirm-key"
    RATCHET_INFO        = "age-terminal.org/v12/ratchet"
    REKEY_INFO          = "age-terminal.org/v12/rekey"

    # Paths. "~/" is what File.expand_path(..., home: true) expands; a path
    # without it would resolve against the current directory instead of $HOME.
    AUTHORIZED_KEYS_DIR   = ".age"
    AUTHORIZED_KEYS_FILE  = "authorized_keys"
    IDENTITY_DIR          = "~/.age"
    DEFAULT_IDENTITY_FILE = "~/.age/identity"
    DEFAULT_HOST_KEY_FILE = "~/.age/host_key"
    DEFAULT_KNOWN_HOSTS   = "~/.age/known_hosts"
  end

  class Error < Exception; end

  # Splits "[user@]host[:rest]" addresses, where `rest` is a remote path for a
  # copy destination and a port for a bare host argument.
  module Address
    # `username` is nil when the spec carries no user, `remainder` is nil when
    # the host has no ':' suffix.
    record Split, username : String?, host : String, remainder : String?

    # The user separator only counts before the first ':', so an '@' inside a
    # path ("host:/tmp/a@b") stays part of the path. A bracketed IPv6 host
    # ("[::1]" or "[::1]:port") is unwrapped, and a bare literal keeps all of
    # its colons instead of being split into a host and a port.
    def self.split(spec : String) : Split
      colon = spec.index(':')
      if at = spec.index('@')
        return split_host(spec[at + 1..], spec[0...at]) if colon.nil? || at < colon
      end
      split_host(spec, nil)
    end

    private def self.split_host(text : String, username : String?) : Split
      if text.starts_with?('[')
        if close = text.index(']')
          inner = text[1...close]
          after = text[close + 1..]
          if after.starts_with?(':')
            return Split.new(username, inner, after[1..])
          elsif after.empty?
            return Split.new(username, inner, nil)
          end
        end
        return Split.new(username, text, nil)
      end

      colon = text.index(':')
      return Split.new(username, text, nil) unless colon
      return Split.new(username, text, nil) if ipv6_literal?(text)

      Split.new(username, text[0...colon], text[colon + 1..])
    end

    # A bare IPv6 literal either compresses its groups with "::" or spells out
    # all eight of them, and holds nothing but hex digits, dots and colons. A
    # host with a colon-separated suffix and a path after a host match neither.
    private def self.ipv6_literal?(text : String) : Bool
      address = text.split('%', 2).first
      return false unless address.includes?("::") || address.count(':') == 7
      address.each_char.all? do |char|
        char.ascii_number? || ('a' <= char <= 'f') || ('A' <= char <= 'F') || char == ':' || char == '.'
      end
    end
  end
end
