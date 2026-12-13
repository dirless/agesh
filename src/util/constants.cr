module AgeSh
  module Constants
    VERSION          = "0.6.2"
    PROTOCOL_VERSION = 8_u8
    DEFAULT_PORT     = 2202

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

    # Handshake sizes. The client nonce makes each host key challenge fresh, and
    # the host material binds that challenge to both ephemeral keys and the host
    # key, so a proof cannot be relayed onto another handshake.
    KEY_SIZE           = 32
    NONCE_SIZE         = 32
    HOST_MATERIAL_SIZE = NONCE_SIZE + KEY_SIZE * 3

    # HKDF info strings
    TRANSPORT_INFO = "age-terminal.org/v1/transport"
    SEND_INFO      = "age-terminal.org/v1/send"
    RECV_INFO      = "age-terminal.org/v1/recv"

    # Domain separation prefixes for everything hashed or MACed by the
    # handshake and the authentication phase.
    TRANSCRIPT_INFO    = "age-terminal.org/v6/transcript"
    AUTH_PROOF_INFO    = "age-terminal.org/v6/auth-proof"
    AUTH_CONFIRM_INFO  = "age-terminal.org/v6/auth-confirm"
    CONFIRM_KEY_INFO   = "age-terminal.org/v6/confirm-key"
    HOST_MATERIAL_INFO = "age-terminal.org/v6/host-key-challenge"
    HOST_PROOF_INFO    = "age-terminal.org/v6/host-proof"

    # HKDF info labels of the two challenge wraps. They differ from each other
    # and from the age file label, so neither wrap opens as the other or as an
    # age file stanza.
    AUTH_WRAP_INFO = "age-terminal.org/v8/auth-wrap"
    HOST_WRAP_INFO = "age-terminal.org/v8/host-wrap"

    # Protocol version 9 (post-quantum only). The next step folds this into
    # PROTOCOL_VERSION.
    PROTOCOL_VERSION_V9 = 9_u8

    # Every v9 label lives in one namespace, distinct from each other and from
    # age's "age-encryption.org/..." labels.
    V9_H1_INFO             = "age-terminal.org/v9/relay-binding"
    V9_H2_INFO             = "age-terminal.org/v9/transcript"
    V9_TRANSPORT_INFO      = "age-terminal.org/v9/transport"
    V9_HOST_WRAP_KEY_INFO  = "age-terminal.org/v9/host-wrap-key"
    V9_HOST_PROOF_KEY_INFO = "age-terminal.org/v9/host-proof-key"
    V9_AUTH_WRAP_KEY_INFO  = "age-terminal.org/v9/auth-wrap-key"
    V9_AUTH_PROOF_KEY_INFO = "age-terminal.org/v9/auth-proof-key"
    V9_AUTH_PROOF_INFO     = "age-terminal.org/v9/auth-proof"
    V9_KEY_CONFIRM_INFO    = "age-terminal.org/v9/key-confirm"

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
        char.ascii_number? || ('a' <= char <= 'f') || char == ':' || char == '.'
      end
    end
  end
end
