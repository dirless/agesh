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
  end

  describe ".write_key_exchange / .read_key_exchange" do
    it "round-trips an ephemeral public key" do
      ephemeral_pub = Random::Secure.random_bytes(32)
      message = AgeSh::Messages.write_key_exchange(ephemeral_pub)
      assert_equal ephemeral_pub, AgeSh::Messages.read_key_exchange(message)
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
  end

  describe ".write_auth_response / .read_auth_response" do
    it "round-trips the challenge proof" do
      response = Random::Secure.random_bytes(32)
      message = AgeSh::Messages.write_auth_response(response)
      assert_equal response, AgeSh::Messages.read_auth_response(message)
    end
  end

  describe ".write_auth_result / .read_auth_result" do
    it "round-trips a successful result" do
      message = AgeSh::Messages.write_auth_result(true)
      success, message_text = AgeSh::Messages.read_auth_result(message)
      assert success
      assert_equal "", message_text
    end

    it "round-trips a failure with a message" do
      text = "key not authorized"
      message = AgeSh::Messages.write_auth_result(false, text)
      success, message_text = AgeSh::Messages.read_auth_result(message)
      refute success
      assert_equal text, message_text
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
