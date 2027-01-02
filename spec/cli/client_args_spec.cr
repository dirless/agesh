require "../support/minitest_helper"

# The client command line. The rules live in `AgeSh::Client::ArgParser` rather
# than in the entry point, so nothing here has to run the program: the defaults
# handed to `parse_host_arg` are what `parse` computed from the environment and
# from earlier options, so a part of an operand that is absent must leave them
# alone.
describe AgeSh::Client::ArgParser do
  describe ".parse_host_arg" do
    it "keeps the default username and port for a plain host" do
      username, host, port = AgeSh::Client::ArgParser.parse_host_arg("example.com", "bob", 2202)

      assert_equal "bob", username
      assert_equal "example.com", host
      assert_equal 2202, port
    end

    it "takes the user from user@host" do
      username, host, port = AgeSh::Client::ArgParser.parse_host_arg("alice@example.com", "bob", 2202)

      assert_equal "alice", username
      assert_equal "example.com", host
      assert_equal 2202, port
    end

    it "takes the port from host:port and keeps the default user" do
      username, host, port = AgeSh::Client::ArgParser.parse_host_arg("example.com:2222", "bob", 2202)

      assert_equal "bob", username
      assert_equal "example.com", host
      assert_equal 2222, port
    end

    it "takes both user and port from user@host:port" do
      username, host, port = AgeSh::Client::ArgParser.parse_host_arg("alice@example.com:2299", "bob", 2202)

      assert_equal "alice", username
      assert_equal "example.com", host
      assert_equal 2299, port
    end

    it "unwraps a bracketed IPv6 host" do
      username, host, port = AgeSh::Client::ArgParser.parse_host_arg("[::1]", "bob", 2202)

      assert_equal "bob", username
      assert_equal "::1", host
      assert_equal 2202, port
    end

    it "takes a port after a bracketed IPv6 host" do
      username, host, port = AgeSh::Client::ArgParser.parse_host_arg("[::1]:2299", "bob", 2202)

      assert_equal "bob", username
      assert_equal "::1", host
      assert_equal 2299, port
    end

    it "keeps the colons of a bare IPv6 literal out of the port" do
      # No brackets, so a "first colon ends the host" rule would read "1" as the
      # port. The literal is recognised and the default port stays.
      username, host, port = AgeSh::Client::ArgParser.parse_host_arg("::1", "bob", 2202)

      assert_equal "bob", username
      assert_equal "::1", host
      assert_equal 2202, port
    end

    it "recognises a bare IPv6 literal with uppercase hex digits" do
      username, host, port = AgeSh::Client::ArgParser.parse_host_arg("2001:DB8::1", "bob", 2202)

      assert_equal "bob", username
      assert_equal "2001:DB8::1", host
      assert_equal 2202, port
    end

    it "raises a usage error for a suffix that is not a usable port" do
      # A bad port must never silently fall back to the default: the user asked
      # for a specific one.
      ["example.com:", "example.com:abc", "example.com:0", "example.com:65536",
       "example.com:22 02", "example.com:-1"].each do |arg|
        error = assert_raises(AgeSh::UsageError) do
          AgeSh::Client::ArgParser.parse_host_arg(arg, "bob", 2202)
        end
        assert_includes error.message.to_s, arg.inspect
      end
    end

    it "does not read an @ after the first colon as a user separator" do
      # "host:/tmp/a@b" is a host with a path: the '@' stays in the remainder,
      # which is then rejected as a port instead of turning the prefix into a
      # username.
      error = assert_raises(AgeSh::UsageError) do
        AgeSh::Client::ArgParser.parse_host_arg("example.com:/tmp/a@b", "bob", 2202)
      end
      assert_includes error.message.to_s, "/tmp/a@b"
    end

    it "only splits at the first @ of a user@host" do
      username, host, port = AgeSh::Client::ArgParser.parse_host_arg("alice@b@c.example", "bob", 2202)

      assert_equal "alice", username
      assert_equal "b@c.example", host
      assert_equal 2202, port
    end
  end

  describe ".parse" do
    it "fills the defaults from the environment and the constants" do
      config = AgeSh::Client::ArgParser.parse(["example.com"])

      assert_equal ENV["USER"]?, config.username
      assert_equal "example.com", config.host
      assert_equal AgeSh::Constants::DEFAULT_PORT, config.port
      assert(config.identity_file.ends_with?(".age/identity"))
      assert_equal AgeSh::Client::KnownHosts.default_path, config.known_hosts_file
    end

    it "takes the port, identity and known_hosts from their options" do
      config = AgeSh::Client::ArgParser.parse(
        ["-p", "2299", "-i", "/tmp/id", "-H", "/tmp/known_hosts", "bob@example.com"]
      )

      assert_equal "bob", config.username
      assert_equal "example.com", config.host
      assert_equal 2299, config.port
      assert_equal "/tmp/id", config.identity_file
      assert_equal "/tmp/known_hosts", config.known_hosts_file
    end

    it "reads the port from the host operand" do
      config = AgeSh::Client::ArgParser.parse(["bob@example.com:2299"])

      assert_equal "bob", config.username
      assert_equal 2299, config.port
    end

    it "accepts a host that starts with a dash after a bare --" do
      config = AgeSh::Client::ArgParser.parse(["--", "-host.example"])

      assert_equal "-host.example", config.host
    end

    it "rejects an unknown option instead of treating it as a host" do
      error = assert_raises(AgeSh::UsageError) do
        AgeSh::Client::ArgParser.parse(["-x", "example.com"])
      end
      assert_includes error.message.to_s, "-x"
    end

    it "rejects a missing host" do
      error = assert_raises(AgeSh::UsageError) { AgeSh::Client::ArgParser.parse(["-p", "2299"]) }
      assert_includes error.message.to_s, "no host specified"
    end

    it "rejects a second positional instead of connecting to the last one" do
      error = assert_raises(AgeSh::UsageError) do
        AgeSh::Client::ArgParser.parse(["--", "first.example.com", "second.example.com"])
      end
      assert_includes error.message.to_s, "second.example.com"
    end

    it "rejects a second positional host before the end of options too" do
      error = assert_raises(AgeSh::UsageError) do
        AgeSh::Client::ArgParser.parse(["first.example.com", "second.example.com"])
      end
      assert_includes error.message.to_s, "second.example.com"
    end

    it "rejects a host after a bare -- when one was already given" do
      error = assert_raises(AgeSh::UsageError) do
        AgeSh::Client::ArgParser.parse(["first.example.com", "--", "second.example.com"])
      end
      assert_includes error.message.to_s, "second.example.com"
    end

    it "rejects an option left without its value" do
      assert_raises(AgeSh::UsageError) { AgeSh::Client::ArgParser.parse(["example.com", "-p"]) }
      assert_raises(AgeSh::UsageError) { AgeSh::Client::ArgParser.parse(["example.com", "-i"]) }
      assert_raises(AgeSh::UsageError) { AgeSh::Client::ArgParser.parse(["example.com", "-H"]) }
    end
  end
end

describe "agesh strict host keys" do
  it "is off by default and on with the flag or the environment" do
    ENV.delete("AGESH_STRICT_HOST_KEYS")
    refute AgeSh::Client::ArgParser.parse(["example.com"]).strict_host_keys?
    assert AgeSh::Client::ArgParser.parse(["--strict-host-keys", "example.com"]).strict_host_keys?
    ENV["AGESH_STRICT_HOST_KEYS"] = "1"
    begin
      assert AgeSh::Client::ArgParser.parse(["example.com"]).strict_host_keys?
    ensure
      ENV.delete("AGESH_STRICT_HOST_KEYS")
    end
  end

  it "only takes a plain off value in the environment as off" do
    ["on", "y", "enabled", "TRUE", "2"].each do |value|
      ENV["AGESH_STRICT_HOST_KEYS"] = value
      assert AgeSh::Client::Connect.strict_from_env?, value
    end
    ["", "0", "false", "No", "OFF"].each do |value|
      ENV["AGESH_STRICT_HOST_KEYS"] = value
      refute AgeSh::Client::Connect.strict_from_env?, value
    end
  ensure
    ENV.delete("AGESH_STRICT_HOST_KEYS")
  end
end

describe "the remote user without USER in the environment" do
  it "is taken from user@host, and is an error when that names none" do
    previous = ENV["USER"]?
    ENV.delete("USER")
    begin
      assert_equal "alice", AgeSh::Client::ArgParser.parse(["alice@example.com"]).username
      error = assert_raises(AgeSh::UsageError) { AgeSh::Client::ArgParser.parse(["example.com"]) }
      assert_includes error.message.to_s, "cannot determine username"
      assert_raises(AgeSh::UsageError) { AgeSh::Client::ArgParser.parse(["@example.com"]) }
    ensure
      ENV["USER"] = previous if previous
    end
  end
end
