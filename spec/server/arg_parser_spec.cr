require "../support/minitest_helper"

private def parse(*args : String) : AgeSh::Server::Config
  AgeSh::Server::ArgParser.parse(args.to_a)
end

# Connects over IPv4 to a listening socket for `config`.
private def ipv4_reaches?(config : AgeSh::Server::Config) : Bool
  server = AgeSh::Server::Listener.listen(config)
  begin
    TCPSocket.new("127.0.0.1", server.local_address.port).close
    true
  rescue Socket::ConnectError
    false
  ensure
    server.close
  end
end

describe AgeSh::Server::ArgParser do
  it "listens on IPv4 only unless asked otherwise" do
    config = AgeSh::Server::ArgParser.parse([] of String)

    refute config.ipv6?
    assert_equal "0.0.0.0", config.bind_address
  end

  it "takes a bind address, port and host key" do
    config = parse("-b", "127.0.0.1", "-p", "2222", "-k", "/tmp/key")

    assert_equal "127.0.0.1", config.bind_address
    assert_equal 2222, config.port
    assert_equal "/tmp/key", config.host_key_path
  end

  it "listens on :: with --ipv6 and no bind address" do
    config = parse("--ipv6")

    assert config.ipv6?
    assert_equal "::", config.bind_address
  end

  it "lets an explicit bind address win over --ipv6, in either order" do
    assert_equal "::1", parse("--ipv6", "-b", "::1").bind_address
    assert_equal "::1", parse("-b", "::1", "--ipv6").bind_address
    assert_equal "0.0.0.0", parse("--ipv6", "--bind", "0.0.0.0").bind_address
    assert_equal "::1", parse("--ipv6", "--", "::1").bind_address
  end

  it "refuses an IPv6 bind address without --ipv6, naming the switch" do
    [["-b", "::"], ["--bind", "::1"], ["-b", "::ffff:127.0.0.1"], ["--", "fe80::1%lo"]].each do |args|
      ex = assert_raises(AgeSh::UsageError) { AgeSh::Server::ArgParser.parse(args) }
      assert_match(/--ipv6/, ex.message.to_s)
    end
  end

  it "rejects what it cannot act on" do
    assert_raises(AgeSh::UsageError) { parse("--nope") }
    assert_raises(AgeSh::UsageError) { parse("-b") }
    assert_raises(AgeSh::UsageError) { parse("-p", "0") }
    assert_raises(AgeSh::UsageError) { parse("--", "a", "b") }
  end
end

describe "the listening socket" do
  it "resolves a name to IPv4 without --ipv6" do
    server = AgeSh::Server::Listener.listen(AgeSh::Server::Config.new("localhost", 0))
    begin
      assert_equal Socket::Family::INET, server.local_address.family
    ensure
      server.close
    end
  end

  # Linux with net.ipv6.bindv6only=0, the default.
  it "also accepts IPv4 clients on ::" do
    assert ipv4_reaches?(AgeSh::Server::Config.new("::", 0, ipv6: true))
  end
end

describe "agesh-server access options" do
  it "allows everyone by default" do
    refute AgeSh::Server::ArgParser.parse([] of String).access.restricts?
    assert AgeSh::Server::ArgParser.parse([] of String).access.permit_root?
    assert AgeSh::Server::ArgParser.parse([] of String).access.permit_locked?
  end

  it "refuses locked accounts only with --no-locked-logins" do
    access = parse("--no-locked-logins").access
    refute access.permit_locked?
    assert access.permit_root?
    assert access.restricts?
  end

  it "makes --no-locked-logins an error where shadow(5) is missing" do
    file = AgeSh::Server::ConfigFile::Settings.new(path: "/etc/x.toml", lines: {"locked_logins" => 3})
    flag_error = assert_raises(AgeSh::UsageError) do
      AgeSh::Server::ArgParser.check_shadow_support(false, true, file, supported: false)
    end
    assert_includes flag_error.message.to_s, "shadow(5)"
    file_error = assert_raises(AgeSh::Server::ConfigError) do
      AgeSh::Server::ArgParser.check_shadow_support(false, false, file, supported: false)
    end
    assert_includes file_error.message.to_s, %(/etc/x.toml:3: key "locked_logins")
    AgeSh::Server::ArgParser.check_shadow_support(true, false, file, supported: false)
    AgeSh::Server::ArgParser.check_shadow_support(false, true, file, supported: true)
  end

  it "takes comma-separated and repeated lists" do
    access = parse("--allow-users", "a,b", "--allow-users", "c", "--deny-users", "d",
      "--allow-groups", "g", "--deny-groups", "h, i", "--no-root-login").access
    assert_equal ["a", "b", "c"], access.allow_users
    assert_equal ["d"], access.deny_users
    assert_equal ["g"], access.allow_groups
    assert_equal ["h", "i"], access.deny_groups
    refute access.permit_root?
  end

  it "rejects a missing or empty list" do
    assert_raises(AgeSh::UsageError) { parse("--allow-users") }
    assert_raises(AgeSh::UsageError) { parse("--deny-groups", ",") }
  end
end
