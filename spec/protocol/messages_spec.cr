require "../support/minitest_helper"

private def write_env_entry(io : IO, key : String, value : String) : Nil
  io.print(key)
  io.write_byte(0_u8)
  io.print(value)
  io.write_byte(0_u8)
end

describe AgeSh::Messages do
  describe ".write_version / .read_version" do
    it "round-trips the protocol version" do
      message = AgeSh::Messages.write_version
      assert_equal AgeSh::Constants::PROTOCOL_VERSION, AgeSh::Messages.read_version(message)
      assert_equal 2, message.size
    end

    it "round-trips an explicit version" do
      message = AgeSh::Messages.write_version(7_u8)
      assert_equal 7_u8, AgeSh::Messages.read_version(message)
    end

    it "raises AgeSh::Error on a truncated version message" do
      assert_raises(AgeSh::Error) do
        AgeSh::Messages.read_version(Bytes[AgeSh::Constants::MSG_VERSION])
      end
    end

    it "rejects a version message with trailing bytes" do
      assert_raises(AgeSh::Error) do
        AgeSh::Messages.read_version(Bytes[AgeSh::Constants::MSG_VERSION, 4_u8, 0_u8])
      end
    end
  end

  describe ".write_key_exchange / .read_key_exchange" do
    it "round-trips an ephemeral encapsulation key and a client nonce" do
      ek = Random::Secure.random_bytes(1216)
      nonce = Random::Secure.random_bytes(32)
      message = AgeSh::Messages.write_key_exchange(ek, nonce)
      assert_equal 1 + 1216 + 32, message.size
      parsed_ek, parsed_nonce = AgeSh::Messages.read_key_exchange(message)
      assert_equal ek, parsed_ek
      assert_equal nonce, parsed_nonce
    end

    it "refuses any other length, short or long" do
      message = AgeSh::Messages.write_key_exchange(Random::Secure.random_bytes(1216), Random::Secure.random_bytes(32))
      assert_raises(AgeSh::Error) { AgeSh::Messages.read_key_exchange(message[0, message.size - 1]) }
      assert_raises(AgeSh::Error) { AgeSh::Messages.read_key_exchange(message + Bytes[0_u8]) }
      assert_raises(AgeSh::Error) { AgeSh::Messages.read_key_exchange(Bytes.new(65)) }
      assert_raises(AgeSh::Error) { AgeSh::Messages.write_key_exchange(Bytes.new(32), Bytes.new(32)) }
      assert_raises(AgeSh::Error) { AgeSh::Messages.write_key_exchange(Bytes.new(1216), Bytes.new(31)) }
    end

    it "refuses another message type" do
      message = AgeSh::Messages.write_key_exchange(Bytes.new(1216), Bytes.new(32))
      message[0] = AgeSh::Constants::MSG_HOST_KEY
      assert_raises(AgeSh::Error) { AgeSh::Messages.read_key_exchange(message) }
    end
  end

  describe ".write_host_key / .read_host_key" do
    it "round-trips the ciphertext and the host key" do
      ct = Random::Secure.random_bytes(1120)
      host_pk = Random::Secure.random_bytes(1216)
      message = AgeSh::Messages.write_host_key(ct, host_pk)
      assert_equal 1 + 1120 + 1216, message.size
      parsed_ct, parsed_host = AgeSh::Messages.read_host_key(message)
      assert_equal ct, parsed_ct
      assert_equal host_pk, parsed_host
    end

    it "refuses any other length, short or long" do
      message = AgeSh::Messages.write_host_key(Bytes.new(1120), Bytes.new(1216))
      assert_raises(AgeSh::Error) { AgeSh::Messages.read_host_key(message[0, message.size - 1]) }
      assert_raises(AgeSh::Error) { AgeSh::Messages.read_host_key(message + Bytes[0_u8]) }
      assert_raises(AgeSh::Error) { AgeSh::Messages.read_host_key(Bytes.new(65)) }
      assert_raises(AgeSh::Error) { AgeSh::Messages.write_host_key(Bytes.new(32), Bytes.new(1216)) }
      assert_raises(AgeSh::Error) { AgeSh::Messages.write_host_key(Bytes.new(1120), Bytes.new(32)) }
    end
  end

  describe ".write_host_challenge / .read_host_challenge" do
    it "round-trips the sealed challenge addressed to the host key" do
      enc = Random::Secure.random_bytes(1120)
      sealed = Random::Secure.random_bytes(48)
      message = AgeSh::Messages.write_host_challenge(enc, sealed)
      assert_equal 1 + 1120 + 48, message.size
      parsed_enc, parsed_sealed = AgeSh::Messages.read_host_challenge(message)
      assert_equal enc, parsed_enc
      assert_equal sealed, parsed_sealed
    end

    it "refuses any other length, short or long" do
      message = AgeSh::Messages.write_host_challenge(Bytes.new(1120), Bytes.new(48))
      assert_raises(AgeSh::Error) { AgeSh::Messages.read_host_challenge(message[0, message.size - 1]) }
      assert_raises(AgeSh::Error) { AgeSh::Messages.read_host_challenge(message + Bytes[0_u8]) }
      assert_raises(AgeSh::Error) { AgeSh::Messages.write_host_challenge(Bytes.new(1120), Bytes.new(49)) }
      assert_raises(AgeSh::Error) { AgeSh::Messages.write_host_challenge(Bytes.new(32), Bytes.new(48)) }
    end
  end

  describe ".write_host_confirm / .read_host_confirm" do
    it "round-trips the host proof" do
      proof = Random::Secure.random_bytes(32)
      message = AgeSh::Messages.write_host_confirm(proof)
      assert_equal proof, AgeSh::Messages.read_host_confirm(message)
    end

    it "refuses a confirmation that is not exactly one proof long" do
      message = AgeSh::Messages.write_host_confirm(Bytes.new(32))
      assert_raises(AgeSh::Error) { AgeSh::Messages.read_host_confirm(message[0, message.size - 1]) }
      assert_raises(AgeSh::Error) { AgeSh::Messages.read_host_confirm(message + Bytes[0_u8]) }
      assert_raises(AgeSh::Error) { AgeSh::Messages.write_host_confirm(Bytes.new(31)) }
    end
  end

  describe ".write_auth_request / .read_auth_request" do
    it "round-trips a username and public key" do
      pubkey = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"
      message = AgeSh::Messages.write_auth_request("alice", pubkey)
      username, parsed_pubkey = AgeSh::Messages.read_auth_request(message)
      assert_equal "alice", username
      assert_equal pubkey, parsed_pubkey
    end

    it "rejects a username with a control character" do
      message = AgeSh::Messages.write_auth_request("alice\nadmin", "age1key")
      assert_raises(AgeSh::Error) do
        AgeSh::Messages.read_auth_request(message)
      end
    end

    it "rejects an empty username" do
      message = AgeSh::Messages.write_auth_request("", "age1key")
      assert_raises(AgeSh::Error) do
        AgeSh::Messages.read_auth_request(message)
      end
    end

    it "rejects lines injected with a username holding a carriage return" do
      message = AgeSh::Messages.write_auth_request("bob\r[INFO] Auth success", "age1key")
      assert_raises(AgeSh::Error) do
        AgeSh::Messages.read_auth_request(message)
      end
    end
  end

  describe ".write_auth_response / .read_auth_response" do
    it "round-trips the challenge proof" do
      response = Random::Secure.random_bytes(32)
      message = AgeSh::Messages.write_auth_response(response)
      assert_equal response, AgeSh::Messages.read_auth_response(message)
    end
  end

  describe ".write_auth_challenge / .read_auth_challenge" do
    it "carries only the wrap, never the challenge" do
      ephemeral_pub = Random::Secure.random_bytes(32)
      wrapped = Random::Secure.random_bytes(49)
      message = AgeSh::Messages.write_auth_challenge(ephemeral_pub, wrapped)
      parsed_ephemeral, parsed_wrapped = AgeSh::Messages.read_auth_challenge(message)
      assert_equal ephemeral_pub, parsed_ephemeral
      assert_equal wrapped, parsed_wrapped
      assert_equal 1 + 32 + 49, message.size
    end
  end

  describe ".write_auth_result / .read_auth_result" do
    it "round-trips a successful result with its key confirmation" do
      confirmation = Random::Secure.random_bytes(32)
      message = AgeSh::Messages.write_auth_result(true, confirmation: confirmation)
      success, message_text, parsed_confirmation = AgeSh::Messages.read_auth_result(message)
      assert success
      assert_equal "", message_text
      assert_equal confirmation, parsed_confirmation
    end

    it "requires a key confirmation for a successful result" do
      assert_raises(AgeSh::Error) do
        AgeSh::Messages.write_auth_result(true)
      end
    end

    it "round-trips a failure with a message" do
      text = "key not authorized"
      message = AgeSh::Messages.write_auth_result(false, text)
      success, message_text, confirmation = AgeSh::Messages.read_auth_result(message)
      refute success
      assert_equal text, message_text
      assert_nil confirmation
    end
  end

  describe ".write_session_setup / .read_session_setup" do
    it "round-trips the terminal parameters and environment" do
      env = {"TERM" => "xterm-256color", "LANG" => "en_US.UTF-8", "COLORTERM" => "truecolor"}
      message = AgeSh::Messages.write_session_setup("screen-256color", 48_u32, 160_u32, env)
      term_type, rows, cols, parsed_env = AgeSh::Messages.read_session_setup(message)
      assert_equal "screen-256color", term_type
      assert_equal 48_u32, rows
      assert_equal 160_u32, cols
      assert_equal env, parsed_env
    end

    it "round-trips an empty environment" do
      env = {} of String => String
      message = AgeSh::Messages.write_session_setup("dumb", 24_u32, 80_u32, env)
      term_type, _rows, _cols, parsed_env = AgeSh::Messages.read_session_setup(message)
      assert_equal "dumb", term_type
      assert_equal env, parsed_env
    end

    it "parses env entries without NUL bytes in keys, values or term type" do
      message = AgeSh::Messages.write_session_setup("xterm-256color", 24_u32, 80_u32, {"FOO" => "bar"})
      term_type, _rows, _cols, env = AgeSh::Messages.read_session_setup(message)

      assert_equal "xterm-256color", term_type
      assert_equal({"FOO" => "bar"}, env)
      assert_equal "bar", env["FOO"]

      refute_includes term_type, "\0"
      env.each do |key, value|
        refute_includes key, "\0"
        refute_includes value, "\0"
      end
    end

    it "raises AgeSh::Error when an integer field is truncated" do
      message = AgeSh::Messages.write_session_setup("xterm", 24_u32, 80_u32, {} of String => String)
      truncated = message[0, message.size - 3]
      assert_raises(AgeSh::Error) do
        AgeSh::Messages.read_session_setup(truncated)
      end
    end

    it "raises AgeSh::Error when the term type has no terminator" do
      io = IO::Memory.new
      io.write_byte(AgeSh::Constants::MSG_SESSION_SETUP)
      io.print("xterm")
      io.write(Bytes[0x01_u8, 0x02_u8, 0x03_u8, 0x04_u8, 0x05_u8, 0x06_u8])
      assert_raises(AgeSh::Error) do
        AgeSh::Messages.read_session_setup(io.to_slice)
      end
    end

    it "raises AgeSh::Error when env_count exceeds the remaining payload" do
      io = IO::Memory.new
      io.write_byte(AgeSh::Constants::MSG_SESSION_SETUP)
      io.print("xterm")
      io.write_byte(0_u8)
      io.write_bytes(24_u32, IO::ByteFormat::BigEndian)
      io.write_bytes(80_u32, IO::ByteFormat::BigEndian)
      io.write_bytes(0xFFFF_u16, IO::ByteFormat::BigEndian)
      assert_raises(AgeSh::Error) do
        AgeSh::Messages.read_session_setup(io.to_slice)
      end
    end

    it "raises AgeSh::Error on duplicate env keys" do
      io = IO::Memory.new
      io.write_byte(AgeSh::Constants::MSG_SESSION_SETUP)
      io.print("xterm")
      io.write_byte(0_u8)
      io.write_bytes(24_u32, IO::ByteFormat::BigEndian)
      io.write_bytes(80_u32, IO::ByteFormat::BigEndian)
      io.write_bytes(2_u16, IO::ByteFormat::BigEndian)
      write_env_entry(io, "HOME", "/root")
      write_env_entry(io, "HOME", "/home/alice")
      assert_raises(AgeSh::Error) do
        AgeSh::Messages.read_session_setup(io.to_slice)
      end
    end

    it "raises AgeSh::Error on an empty env key" do
      io = IO::Memory.new
      io.write_byte(AgeSh::Constants::MSG_SESSION_SETUP)
      io.print("xterm")
      io.write_byte(0_u8)
      io.write_bytes(24_u32, IO::ByteFormat::BigEndian)
      io.write_bytes(80_u32, IO::ByteFormat::BigEndian)
      io.write_bytes(1_u16, IO::ByteFormat::BigEndian)
      write_env_entry(io, "", "value")
      assert_raises(AgeSh::Error) do
        AgeSh::Messages.read_session_setup(io.to_slice)
      end
    end
  end

  describe ".write_session_ready / .read_session_ready" do
    it "round-trips a successful ready" do
      message = AgeSh::Messages.write_session_ready(true)
      success, message_text = AgeSh::Messages.read_session_ready(message)
      assert success
      assert_equal "", message_text
    end

    it "round-trips a failed ready with a message" do
      message = AgeSh::Messages.write_session_ready(false, "pty allocation failed")
      success, message_text = AgeSh::Messages.read_session_ready(message)
      refute success
      assert_equal "pty allocation failed", message_text
    end
  end

  describe ".write_exec_setup / .read_exec_setup" do
    it "round-trips an argv whose arguments hold spaces, quotes and an empty string" do
      argv = ["rsync", "--server", "-logDtpre.iLsfxCIvu", ".", "/tmp/my dir", %q(a"b), %q(c'd), "", "line\nbreak"]
      env = {"HOME" => "/home/alice", "LANG" => "en_US.UTF-8"}
      message = AgeSh::Messages.write_exec_setup(argv, env)
      parsed_argv, parsed_env = AgeSh::Messages.read_exec_setup(message)

      assert_equal argv, parsed_argv
      assert_equal env, parsed_env
      assert_equal 9, parsed_argv.size
      assert_equal "", parsed_argv[7]
      assert_includes parsed_argv, "/tmp/my dir"
      parsed_argv.each do |arg|
        refute_includes arg, "\0"
      end
      parsed_env.each do |key, value|
        refute_includes key, "\0"
        refute_includes value, "\0"
      end
    end

    it "round-trips an argv with no environment" do
      argv = ["uptime"]
      message = AgeSh::Messages.write_exec_setup(argv)
      parsed_argv, parsed_env = AgeSh::Messages.read_exec_setup(message)

      assert_equal argv, parsed_argv
      assert parsed_env.empty?
    end

    it "keeps a tab-separated argument in one piece" do
      argv = ["printf", "a\tb", "c d"]
      parsed_argv, _env = AgeSh::Messages.read_exec_setup(AgeSh::Messages.write_exec_setup(argv))

      assert_equal argv, parsed_argv
    end

    it "raises AgeSh::Error on an empty argv list" do
      assert_raises(AgeSh::Error) do
        AgeSh::Messages.write_exec_setup([] of String)
      end
    end

    it "raises AgeSh::Error when an argument holds a NUL byte" do
      assert_raises(AgeSh::Error) do
        AgeSh::Messages.write_exec_setup(["ls", "a\0b"])
      end
    end

    it "raises AgeSh::Error when the env count is truncated" do
      message = AgeSh::Messages.write_exec_setup(["ls"])
      truncated = message[0, 4]
      assert_raises(AgeSh::Error) do
        AgeSh::Messages.read_exec_setup(truncated)
      end
    end

    it "raises AgeSh::Error when an argument has no terminator" do
      message = Bytes[AgeSh::Constants::MSG_EXEC_SETUP, 0x00_u8, 0x01_u8, 0x6c_u8, 0x73_u8]
      assert_raises(AgeSh::Error) do
        AgeSh::Messages.read_exec_setup(message)
      end
    end

    it "raises AgeSh::Error when argc is zero" do
      io = IO::Memory.new
      io.write_byte(AgeSh::Constants::MSG_EXEC_SETUP)
      io.write_bytes(0_u16, IO::ByteFormat::BigEndian)
      io.write_bytes(0_u16, IO::ByteFormat::BigEndian)
      assert_raises(AgeSh::Error) do
        AgeSh::Messages.read_exec_setup(io.to_slice)
      end
    end

    it "raises AgeSh::Error when argc exceeds the remaining payload" do
      io = IO::Memory.new
      io.write_byte(AgeSh::Constants::MSG_EXEC_SETUP)
      io.write_bytes(0xFFFF_u16, IO::ByteFormat::BigEndian)
      io.print("ls")
      io.write_byte(0_u8)
      assert_raises(AgeSh::Error) do
        AgeSh::Messages.read_exec_setup(io.to_slice)
      end
    end

    it "raises AgeSh::Error when env_count exceeds the remaining payload" do
      io = IO::Memory.new
      io.write_byte(AgeSh::Constants::MSG_EXEC_SETUP)
      io.write_bytes(1_u16, IO::ByteFormat::BigEndian)
      io.print("ls")
      io.write_byte(0_u8)
      io.write_bytes(0xFFFF_u16, IO::ByteFormat::BigEndian)
      write_env_entry(io, "HOME", "/root")
      assert_raises(AgeSh::Error) do
        AgeSh::Messages.read_exec_setup(io.to_slice)
      end
    end

    it "raises AgeSh::Error on duplicate env keys" do
      io = IO::Memory.new
      io.write_byte(AgeSh::Constants::MSG_EXEC_SETUP)
      io.write_bytes(1_u16, IO::ByteFormat::BigEndian)
      io.print("ls")
      io.write_byte(0_u8)
      io.write_bytes(2_u16, IO::ByteFormat::BigEndian)
      write_env_entry(io, "PATH", "/bin")
      write_env_entry(io, "PATH", "/usr/bin")
      assert_raises(AgeSh::Error) do
        AgeSh::Messages.read_exec_setup(io.to_slice)
      end
    end
  end

  describe ".read_auth_request" do
    it "raises AgeSh::Error when the public key has no terminator" do
      message = Bytes[AgeSh::Constants::MSG_AUTH_REQUEST, 0x61_u8, 0x00_u8, 0x61_u8, 0x67_u8, 0x65_u8]
      assert_raises(AgeSh::Error) do
        AgeSh::Messages.read_auth_request(message)
      end
    end
  end
end
