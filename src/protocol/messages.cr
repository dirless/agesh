require "io/memory"

module AgeSh
  module Messages
    # Longest account name a client may claim. A username reaches a log line and
    # a passwd lookup, so it is bounded, control-character free and has no path
    # separators (see `validate_username!`).
    MAX_USERNAME_SIZE = 256

    # Version message: [type=0x01][version=u8]
    def self.write_version(version : UInt8 = Constants::PROTOCOL_VERSION) : Bytes
      Bytes[Constants::MSG_VERSION, version]
    end

    def self.read_version(data : Bytes) : UInt8
      raise Error.new("Version message must be exactly 2 bytes, got #{data.size}") unless data.size == 2
      raise Error.new("Not a version message") unless data[0] == Constants::MSG_VERSION
      data[1]
    end

    # Key exchange: [type=0x10][ek: 1216][client_nonce: 32]
    #
    # `ek` is the client's ephemeral X-Wing encapsulation key. The nonce is
    # chosen before the server's host key is known; it keeps the host key
    # challenge that follows fresh and gives the transcript a value only this
    # client-server pair has seen.
    def self.write_key_exchange(ek : Bytes, nonce : Bytes) : Bytes
      require_size!(ek, Crypto::PQKey::PUBLIC_KEY_SIZE, "Ephemeral key")
      require_size!(nonce, Constants::NONCE_SIZE, "Client nonce")
      join(Constants::MSG_KEY_EXCHANGE, ek, nonce)
    end

    def self.read_key_exchange(data : Bytes) : {Bytes, Bytes}
      ek_size = Crypto::PQKey::PUBLIC_KEY_SIZE
      expected = 1 + ek_size + Constants::NONCE_SIZE
      raise Error.new("Key exchange message must be #{expected} bytes, got #{data.size}") unless data.size == expected
      raise Error.new("Not a key exchange message") unless data[0] == Constants::MSG_KEY_EXCHANGE
      {data[1, ek_size], data[1 + ek_size, Constants::NONCE_SIZE]}
    end

    # Host key announcement: [type=0x11][ct: 1120][host_pk: 1216]
    #
    # `ct` is the server's X-Wing encapsulation to the client's ephemeral key;
    # `host_pk` is the server's long-term X-Wing public key. The client pins the
    # host key in `~/.age/known_hosts` and then challenges it with
    # MSG_HOST_CHALLENGE before it sends anything worth reading.
    def self.write_host_key(ct : Bytes, host_pk : Bytes) : Bytes
      require_size!(ct, Crypto::PQKey::CIPHERTEXT_SIZE, "Ciphertext")
      require_size!(host_pk, Crypto::PQKey::PUBLIC_KEY_SIZE, "Host key")
      join(Constants::MSG_HOST_KEY, ct, host_pk)
    end

    def self.read_host_key(data : Bytes) : {Bytes, Bytes}
      ct_size = Crypto::PQKey::CIPHERTEXT_SIZE
      expected = 1 + ct_size + Crypto::PQKey::PUBLIC_KEY_SIZE
      raise Error.new("Host key message must be #{expected} bytes, got #{data.size}") unless data.size == expected
      raise Error.new("Not a host key message") unless data[0] == Constants::MSG_HOST_KEY
      {data[1, ct_size], data[1 + ct_size, Crypto::PQKey::PUBLIC_KEY_SIZE]}
    end

    # Host key challenge: [type=0x12][enc: 1120][sealed: 48]
    #
    # `sealed` is H1 (32 bytes) sealed to the host key with a 16 byte tag. Only
    # a party holding the host secret key can open it, and H1 names the nonce,
    # the ephemeral exchange and the host key, so a challenge cannot be relayed
    # from another handshake.
    def self.write_host_challenge(enc : Bytes, sealed : Bytes) : Bytes
      require_size!(enc, Crypto::PQKey::CIPHERTEXT_SIZE, "Host challenge encapsulation")
      require_size!(sealed, Crypto::Transcript::HOST_CHALLENGE_SEALED_SIZE, "Sealed host challenge")
      join(Constants::MSG_HOST_CHALLENGE, enc, sealed)
    end

    def self.read_host_challenge(data : Bytes) : {Bytes, Bytes}
      enc_size = Crypto::PQKey::CIPHERTEXT_SIZE
      expected = 1 + enc_size + Crypto::Transcript::HOST_CHALLENGE_SEALED_SIZE
      raise Error.new("Host key challenge must be #{expected} bytes, got #{data.size}") unless data.size == expected
      raise Error.new("Not a host key challenge") unless data[0] == Constants::MSG_HOST_CHALLENGE
      {data[1, enc_size], data[1 + enc_size, Crypto::Transcript::HOST_CHALLENGE_SEALED_SIZE]}
    end

    # Host key confirmation: [type=0x13][proof: 32]
    #
    # The proof is a MAC only the holder of the host secret key can compute (see
    # `Crypto::Transcript.host_proof`).
    def self.write_host_confirm(proof : Bytes) : Bytes
      require_size!(proof, Crypto::Transcript::DIGEST_SIZE, "Host proof")
      join(Constants::MSG_HOST_CONFIRM, proof)
    end

    def self.read_host_confirm(data : Bytes) : Bytes
      expected = 1 + Crypto::Transcript::DIGEST_SIZE
      raise Error.new("Host key confirmation must be #{expected} bytes, got #{data.size}") unless data.size == expected
      raise Error.new("Not a host key confirmation") unless data[0] == Constants::MSG_HOST_CONFIRM
      data[1, Crypto::Transcript::DIGEST_SIZE]
    end

    # The longest age1pq public key is Crypto::PQKey::MAX_PUBLIC_KEY_CHARS
    # characters; the username and each NUL terminator come on top.
    MAX_AUTH_REQUEST_SIZE = 1 + (MAX_USERNAME_SIZE + 1) + (Crypto::PQKey::MAX_PUBLIC_KEY_CHARS + 1)

    # Auth request: [type=0x20][username: null-terminated][age1pq_pubkey: null-terminated]
    def self.write_auth_request(username : String, pubkey : String) : Bytes
      io = IO::Memory.new
      io.write_byte(Constants::MSG_AUTH_REQUEST)
      write_cstring(io, username)
      write_cstring(io, pubkey)
      io.to_slice
    end

    # The public key field is only length checked here; the caller parses it.
    def self.read_auth_request(data : Bytes) : {String, String}
      raise Error.new("Auth request too short") if data.size < 4
      raise Error.new("Auth request too long: #{data.size} bytes") if data.size > MAX_AUTH_REQUEST_SIZE
      raise Error.new("Not an auth request") unless data[0] == Constants::MSG_AUTH_REQUEST
      # The first null separator splits username from pubkey
      reader = IO::Memory.new(data[1, data.size - 1])
      username = read_cstring(reader)
      pubkey = read_cstring(reader, Crypto::PQKey::MAX_PUBLIC_KEY_CHARS)
      unless reader.pos == reader.size
        raise Error.new("Auth request has #{reader.size - reader.pos} trailing bytes")
      end
      validate_username!(username)
      {username, pubkey}
    end

    # A username is used for a passwd lookup and echoed into log lines, so it
    # must be a plain account name. Control characters would let a client forge
    # log entries, and separators do not belong in an account name anyway.
    def self.validate_username!(username : String) : Nil
      raise Error.new("Empty username") if username.empty?
      unless username.valid_encoding?
        raise Error.new("Username is not valid UTF-8")
      end
      if username.bytesize > MAX_USERNAME_SIZE
        raise Error.new("Username is too long: #{username.bytesize} bytes")
      end
      username.each_char do |char|
        if char.control? || char == '/' || char == ':'
          raise Error.new("Username contains an invalid character (0x#{char.ord.to_s(16)})")
        end
      end
    end

    AUTH_CHALLENGE_SEALED_SIZE = Constants::CHALLENGE_SIZE + Crypto::Transcript::DIGEST_SIZE + Crypto::KemWrap::TAG_SIZE
    AUTH_CHALLENGE_SIZE        = 1 + Crypto::PQKey::CIPHERTEXT_SIZE + AUTH_CHALLENGE_SEALED_SIZE

    # Auth challenge: [type=0x21][enc: 1120][sealed: 80]
    #
    # The challenge itself is only ever inside the sealed payload (challenge ||
    # H2 plus the tag), which only the holder of the client's key can open.
    def self.write_auth_challenge(enc : Bytes, sealed : Bytes) : Bytes
      require_size!(enc, Crypto::PQKey::CIPHERTEXT_SIZE, "Encapsulation")
      require_size!(sealed, AUTH_CHALLENGE_SEALED_SIZE, "Sealed challenge")
      msg = Bytes.new(AUTH_CHALLENGE_SIZE)
      msg[0] = Constants::MSG_AUTH_CHALLENGE
      enc.copy_to(msg[1, enc.size])
      sealed.copy_to(msg[1 + enc.size, sealed.size])
      msg
    end

    def self.read_auth_challenge(data : Bytes) : {Bytes, Bytes}
      unless data.size == AUTH_CHALLENGE_SIZE
        raise Error.new("Auth challenge wrong size: #{data.size}, expected #{AUTH_CHALLENGE_SIZE}")
      end
      raise Error.new("Not an auth challenge") unless data[0] == Constants::MSG_AUTH_CHALLENGE
      enc_size = Crypto::PQKey::CIPHERTEXT_SIZE
      {data[1, enc_size], data[1 + enc_size, AUTH_CHALLENGE_SEALED_SIZE]}
    end

    # Auth response: [type=0x22][response: 32 bytes]
    def self.write_auth_response(response : Bytes) : Bytes
      raise Error.new("Response must be 32 bytes") unless response.size == 32
      msg = Bytes.new(33)
      msg[0] = Constants::MSG_AUTH_RESPONSE
      response.copy_to(msg[1, 32])
      msg
    end

    def self.read_auth_response(data : Bytes) : Bytes
      raise Error.new("Auth response must be exactly 33 bytes, got #{data.size}") unless data.size == 33
      raise Error.new("Not an auth response") unless data[0] == Constants::MSG_AUTH_RESPONSE
      data[1, 32]
    end

    # Auth result: [type=0x23][status: u8][body]
    #
    # Status 0x00 means accepted and the body is the server's 32-byte key
    # confirmation, which proves it derived the transport keys this client did.
    # Status 0x01 means rejected and the body is a null-terminated message.
    def self.write_auth_result(success : Bool, message : String = "", confirmation : Bytes? = nil) : Bytes
      io = IO::Memory.new
      io.write_byte(Constants::MSG_AUTH_RESULT)
      if success
        confirm = confirmation || raise Error.new("An accepted auth result needs a key confirmation")
        require_size!(confirm, 32, "Key confirmation")
        io.write_byte(0x00_u8)
        io.write(confirm)
      else
        if message.bytesize > MAX_AUTH_RESULT_MESSAGE_SIZE
          raise Error.new("Auth result message is longer than #{MAX_AUTH_RESULT_MESSAGE_SIZE} bytes")
        end
        io.write_byte(0x01_u8)
        write_cstring(io, message)
      end
      io.to_slice
    end

    def self.read_auth_result(data : Bytes) : {Bool, String, Bytes?}
      raise Error.new("Auth result too short") if data.size < 2
      raise Error.new("Not an auth result") unless data[0] == Constants::MSG_AUTH_RESULT
      case data[1]
      when 0x00_u8
        unless data.size == 2 + 32
          raise Error.new("Auth result must carry a 32-byte key confirmation, got #{data.size - 2} bytes")
        end
        {true, "", data[2, 32]}
      when 0x01_u8
        reader = IO::Memory.new(data[2, data.size - 2])
        message = read_cstring(reader, MAX_AUTH_RESULT_MESSAGE_SIZE)
        unless reader.pos == reader.size
          raise Error.new("Auth result has #{reader.size - reader.pos} trailing bytes")
        end
        {false, message, nil}
      else
        raise Error.new("Unknown auth result status: 0x#{data[1].to_s(16)}")
      end
    end

    # Session setup: [type=0x30][term_type: null-terminated][rows: u32 BE][cols: u32 BE][env_count: u16 BE][env: ...]
    def self.write_session_setup(term_type : String, rows : UInt32, cols : UInt32, env : Hash(String, String)) : Bytes
      require_count!(env.size, "Session setup env")
      io = IO::Memory.new
      io.write_byte(Constants::MSG_SESSION_SETUP)
      write_cstring(io, term_type)
      io.write_bytes(rows, IO::ByteFormat::BigEndian)
      io.write_bytes(cols, IO::ByteFormat::BigEndian)
      io.write_bytes(env.size.to_u16, IO::ByteFormat::BigEndian)
      env.each do |key, value|
        write_cstring(io, key)
        write_cstring(io, value)
      end
      io.to_slice
    end

    def self.read_session_setup(data : Bytes) : {String, UInt32, UInt32, Hash(String, String)}
      raise Error.new("Session setup too short") if data.size < 12
      raise Error.new("Not a session setup") unless data[0] == Constants::MSG_SESSION_SETUP
      reader = IO::Memory.new(data[1, data.size - 1])
      term_type = read_cstring(reader)
      rows = read_uint(reader, UInt32)
      cols = read_uint(reader, UInt32)
      env_count = read_uint(reader, UInt16)
      env = read_env(reader, env_count)
      unless reader.pos == reader.size
        raise Error.new("Session setup has #{reader.size - reader.pos} trailing bytes")
      end
      {term_type, rows, cols, env}
    end

    # Session ready: [type=0x31][status: u8][error_message: null-terminated (only when status != 0)]
    def self.write_session_ready(success : Bool, message : String = "") : Bytes
      if success
        Bytes[Constants::MSG_SESSION_READY, 0x00_u8]
      else
        io = IO::Memory.new
        io.write_byte(Constants::MSG_SESSION_READY)
        io.write_byte(0x01_u8)
        write_cstring(io, message)
        io.to_slice
      end
    end

    def self.read_session_ready(data : Bytes) : {Bool, String}
      raise Error.new("Session ready too short") if data.size < 2
      raise Error.new("Not a session ready") unless data[0] == Constants::MSG_SESSION_READY
      case data[1]
      when 0x00_u8
        unless data.size == 2
          raise Error.new("Session ready success must be exactly 2 bytes, got #{data.size}")
        end
        {true, ""}
      when 0x01_u8
        reader = IO::Memory.new(data[2, data.size - 2])
        message = read_cstring(reader)
        unless reader.pos == reader.size
          raise Error.new("Session ready has #{reader.size - reader.pos} trailing bytes")
        end
        {false, message}
      else
        raise Error.new("Unknown session ready status: 0x#{data[1].to_s(16)}")
      end
    end

    # Exec setup: [type=0x32][argc: u16 BE][argv: arg\0 ...][env_count: u16 BE][env: key\0value\0...]
    #
    # argv is sent as a list so that an argument can hold any byte except NUL,
    # including spaces, quotes and newlines, without the far end having to guess
    # where one argument ends and the next begins.
    def self.write_exec_setup(argv : Array(String), env : Hash(String, String) = {} of String => String) : Bytes
      raise Error.new("Exec setup needs at least one argument") if argv.empty?
      if argv.size > UInt16::MAX
        raise Error.new("Exec setup has too many arguments: #{argv.size}")
      end
      require_count!(env.size, "Exec setup env")
      io = IO::Memory.new
      io.write_byte(Constants::MSG_EXEC_SETUP)
      io.write_bytes(argv.size.to_u16, IO::ByteFormat::BigEndian)
      argv.each { |arg| write_cstring(io, arg) }
      io.write_bytes(env.size.to_u16, IO::ByteFormat::BigEndian)
      env.each do |key, value|
        write_cstring(io, key)
        write_cstring(io, value)
      end
      io.to_slice
    end

    def self.read_exec_setup(data : Bytes) : {Array(String), Hash(String, String)}
      raise Error.new("Exec setup too short") if data.size < 3
      raise Error.new("Not an exec setup") unless data[0] == Constants::MSG_EXEC_SETUP
      reader = IO::Memory.new(data[1, data.size - 1])
      argv = read_argv(reader, read_uint(reader, UInt16))
      env_count = read_uint(reader, UInt16)
      env = read_env(reader, env_count)
      unless reader.pos == reader.size
        raise Error.new("Exec setup has #{reader.size - reader.pos} trailing bytes")
      end
      {argv, env}
    end

    # Bounds for the frames read before the peer is authenticated, so that
    # `Framer.read_message` can refuse an oversized header before allocating
    # anything. Handshake frames travel in plaintext and are exactly as large as
    # their message; authentication frames are sealed records, which add
    # Constants::RECORD_OVERHEAD to the message.
    VERSION_SIZE        = 2
    KEY_EXCHANGE_SIZE   = 1 + Crypto::PQKey::PUBLIC_KEY_SIZE + Constants::NONCE_SIZE
    HOST_KEY_SIZE       = 1 + Crypto::PQKey::CIPHERTEXT_SIZE + Crypto::PQKey::PUBLIC_KEY_SIZE
    HOST_CHALLENGE_SIZE = 1 + Crypto::PQKey::CIPHERTEXT_SIZE + Crypto::Transcript::HOST_CHALLENGE_SEALED_SIZE
    HOST_CONFIRM_SIZE   = 1 + Crypto::Transcript::DIGEST_SIZE

    AUTH_RESPONSE_SIZE       = 33
    AUTH_RESULT_SUCCESS_SIZE = 2 + 32
    # A rejection message is at most this many bytes before its terminator;
    # `write_auth_result` refuses a longer one and `read_auth_result` too.
    MAX_AUTH_RESULT_MESSAGE_SIZE = 256
    MAX_AUTH_RESULT_SIZE         = 2 + MAX_AUTH_RESULT_MESSAGE_SIZE + 1

    # Largest sealed frame the server accepts as the auth request or response.
    MAX_AUTH_REQUEST_FRAME  = MAX_AUTH_REQUEST_SIZE + Constants::RECORD_OVERHEAD
    MAX_AUTH_RESPONSE_FRAME = AUTH_RESPONSE_SIZE + Constants::RECORD_OVERHEAD
    # The client expects a challenge but may get a rejection in its place.
    MAX_AUTH_CHALLENGE_FRAME = (AUTH_CHALLENGE_SIZE > MAX_AUTH_RESULT_SIZE ? AUTH_CHALLENGE_SIZE : MAX_AUTH_RESULT_SIZE) + Constants::RECORD_OVERHEAD
    MAX_AUTH_RESULT_FRAME    = (AUTH_RESULT_SUCCESS_SIZE > MAX_AUTH_RESULT_SIZE ? AUTH_RESULT_SUCCESS_SIZE : MAX_AUTH_RESULT_SIZE) + Constants::RECORD_OVERHEAD

    # [type][part][part]...
    private def self.join(type : UInt8, *parts : Bytes) : Bytes
      msg = Bytes.new(1 + parts.sum(&.size))
      msg[0] = type
      offset = 1
      parts.each do |part|
        part.copy_to(msg + offset)
        offset += part.size
      end
      msg
    end

    private def self.require_size!(value : Bytes, size : Int32, name : String) : Nil
      raise Error.new("#{name} must be #{size} bytes") unless value.size == size
    end

    # A u16 count field cannot carry more than UInt16::MAX entries; refuse a
    # larger environment as a protocol error instead of overflowing on write.
    private def self.require_count!(count : Int, name : String) : Nil
      if count > UInt16::MAX
        raise Error.new("#{name} has too many entries: #{count}")
      end
    end

    private def self.write_cstring(io : IO, value : String) : Nil
      if value.includes?('\0')
        raise Error.new("Null byte in field: #{value.inspect}")
      end
      io.print(value)
      io.write_byte(0_u8)
    end

    private def self.read_cstring(reader : IO, max : Int32? = nil) : String
      raw = max ? reader.gets('\0', max + 1) : reader.gets('\0')
      raise Error.new("Truncated null-terminated field") unless raw
      unless raw.ends_with?('\0')
        raise Error.new("Field is longer than #{max} bytes") if max && raw.bytesize > max
        raise Error.new("Null-terminated field is missing its terminator")
      end
      raw.chomp('\0')
    end

    private def self.read_uint(reader : IO, type : T.class) : T forall T
      buffer = Bytes.new(sizeof(T))
      reader.read_fully(buffer)
      IO::ByteFormat::BigEndian.decode(T, buffer)
    rescue IO::EOFError
      raise Error.new("Truncated integer field")
    end

    private def self.read_argv(reader : IO::Memory, count : UInt16) : Array(String)
      raise Error.new("Exec setup has no arguments") if count == 0
      remaining = reader.size - reader.pos
      if count.to_i32 > remaining
        raise Error.new("Arg count #{count} cannot fit in the #{remaining} remaining bytes")
      end
      Array(String).new(count.to_i32) { read_cstring(reader) }
    end

    private def self.read_env(reader : IO::Memory, count : UInt16) : Hash(String, String)
      remaining = reader.size - reader.pos
      if count.to_i32 * 2 > remaining
        raise Error.new("Env count #{count} cannot fit in the #{remaining} remaining bytes")
      end
      env = Hash(String, String).new
      count.times do
        key = read_cstring(reader)
        raise Error.new("Empty env key") if key.empty?
        raise Error.new("Duplicate env key: #{key}") if env.has_key?(key)
        env[key] = read_cstring(reader)
      end
      env
    end
  end
end
