require "io/memory"

module AgeSh
  module Messages
    # Version message: [type=0x01][version=u8]
    def self.write_version(version : UInt8 = Constants::PROTOCOL_VERSION) : Bytes
      Bytes[Constants::MSG_VERSION, version]
    end

    def self.read_version(data : Bytes) : UInt8
      raise Error.new("Version message too short") if data.size < 2
      raise Error.new("Not a version message") unless data[0] == Constants::MSG_VERSION
      data[1]
    end

    # Key exchange message: [type=0x10][ephemeral_public_key: 32 bytes]
    def self.write_key_exchange(ephemeral_pub : Bytes) : Bytes
      raise Error.new("Ephemeral key must be 32 bytes") unless ephemeral_pub.size == 32
      msg = Bytes.new(33)
      msg[0] = Constants::MSG_KEY_EXCHANGE
      ephemeral_pub.copy_to(msg[1, 32])
      msg
    end

    def self.read_key_exchange(data : Bytes) : Bytes
      raise Error.new("Key exchange message too short") if data.size < 33
      raise Error.new("Not a key exchange message") unless data[0] == Constants::MSG_KEY_EXCHANGE
      data[1, 32]
    end

    # Auth request: [type=0x20][username: null-terminated][age_pubkey: null-terminated]
    def self.write_auth_request(username : String, pubkey : String) : Bytes
      io = IO::Memory.new
      io.write_byte(Constants::MSG_AUTH_REQUEST)
      io.print(username)
      io.write_byte(0_u8)
      io.print(pubkey)
      io.write_byte(0_u8)
      io.to_slice
    end

    def self.read_auth_request(data : Bytes) : {String, String}
      raise Error.new("Auth request too short") if data.size < 2
      raise Error.new("Not an auth request") unless data[0] == Constants::MSG_AUTH_REQUEST
      # The first null separator splits username from pubkey
      reader = IO::Memory.new(data[1, data.size - 1])
      username = read_cstring(reader)
      pubkey = read_cstring(reader)
      {username, pubkey}
    end

    # Auth challenge: [type=0x21][challenge: 32 bytes][ephemeral_pub: 32 bytes][wrapped: remainder]
    def self.write_auth_challenge(challenge : Bytes, ephemeral_pub : Bytes, wrapped : Bytes) : Bytes
      raise Error.new("Challenge must be 32 bytes") unless challenge.size == 32
      raise Error.new("Ephemeral pub must be 32 bytes") unless ephemeral_pub.size == 32
      raise Error.new("Wrapped payload must be at least 17 bytes (1 + 16 tag)") if wrapped.size < 17
      msg = Bytes.new(1 + 32 + 32 + wrapped.size)
      msg[0] = Constants::MSG_AUTH_CHALLENGE
      challenge.copy_to(msg[1, 32])
      ephemeral_pub.copy_to(msg[33, 32])
      wrapped.copy_to(msg[65, wrapped.size])
      msg
    end

    def self.read_auth_challenge(data : Bytes) : {Bytes, Bytes, Bytes}
      min_size = 1 + 32 + 32 + 17
      unless data.size >= min_size
        raise Error.new("Auth challenge wrong size: #{data.size}, expected at least #{min_size}")
      end
      raise Error.new("Not an auth challenge") unless data[0] == Constants::MSG_AUTH_CHALLENGE
      {data[1, 32], data[33, 32], data[65, data.size - 65]}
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
      raise Error.new("Auth response too short") if data.size < 33
      raise Error.new("Not an auth response") unless data[0] == Constants::MSG_AUTH_RESPONSE
      data[1, 32]
    end

    # Auth result: [type=0x23][status: u8][message: null-terminated]
    def self.write_auth_result(success : Bool, message : String = "") : Bytes
      io = IO::Memory.new
      io.write_byte(Constants::MSG_AUTH_RESULT)
      io.write_byte(success ? 0x00_u8 : 0x01_u8)
      unless message.empty?
        io.print(message)
      end
      io.write_byte(0_u8)
      io.to_slice
    end

    def self.read_auth_result(data : Bytes) : {Bool, String}
      raise Error.new("Auth result too short") if data.size < 3
      raise Error.new("Not an auth result") unless data[0] == Constants::MSG_AUTH_RESULT
      success = data[1] == 0x00_u8
      message = data.size > 2 ? String.new(data[2, data.size - 2]).rstrip('\0') : ""
      {success, message}
    end

    # Session setup: [type=0x30][term_type: null-terminated][rows: u32 BE][cols: u32 BE][env_count: u16 BE][env: ...]
    def self.write_session_setup(term_type : String, rows : UInt32, cols : UInt32, env : Hash(String, String)) : Bytes
      io = IO::Memory.new
      io.write_byte(Constants::MSG_SESSION_SETUP)
      io.print(term_type)
      io.write_byte(0_u8)
      io.write_bytes(rows, IO::ByteFormat::BigEndian)
      io.write_bytes(cols, IO::ByteFormat::BigEndian)
      io.write_bytes(env.size.to_u16, IO::ByteFormat::BigEndian)
      env.each do |key, value|
        io.print(key)
        io.write_byte(0_u8)
        io.print(value)
        io.write_byte(0_u8)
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
        io.print(message)
        io.write_byte(0_u8)
        io.to_slice
      end
    end

    def self.read_session_ready(data : Bytes) : {Bool, String}
      raise Error.new("Session ready too short") if data.size < 2
      raise Error.new("Not a session ready") unless data[0] == Constants::MSG_SESSION_READY
      success = data[1] == 0x00_u8
      message = data.size > 2 ? String.new(data[2, data.size - 2]).rstrip('\0') : ""
      {success, message}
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
      {argv, env}
    end

    private def self.write_cstring(io : IO, value : String) : Nil
      if value.includes?('\0')
        raise Error.new("Null byte in field: #{value.inspect}")
      end
      io.print(value)
      io.write_byte(0_u8)
    end

    private def self.read_cstring(reader : IO) : String
      raw = reader.gets('\0')
      raise Error.new("Truncated null-terminated field") unless raw
      raise Error.new("Null-terminated field is missing its terminator") unless raw.ends_with?('\0')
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
