require "../support/minitest_helper"
require "../../src/cli/copy.cr"

describe AgeSh::CopyCLI do
  describe ".parse_direct_args" do
    it "separates rsync switches from operands" do
      options = AgeSh::CopyCLI.parse_direct_args(
        ["-p", "2222", "--no-compress", "--bwlimit=1M", "src.bin", "user@host:/tmp/dst.bin"])

      assert_equal 2222, options.port
      refute options.progress?
      assert_equal ["src.bin", "user@host:/tmp/dst.bin"], options.positional
      refute options.core.compress
      assert_equal 1024_i64 * 1024, options.core.bwlimit
    end

    it "parses -l, -i and --progress" do
      options = AgeSh::CopyCLI.parse_direct_args(
        ["-l", "bob", "-i", "/tmp/id", "--progress", "src", "bob@host:dst"])

      assert_equal "bob", options.username
      assert_equal "/tmp/id", options.identity
      assert options.progress?
    end

    it "advances past positional arguments" do
      # Regression: the parse loop used to never advance on an operand, which
      # spun forever and appended the same argument until the process was OOM
      # killed.
      options = AgeSh::CopyCLI.parse_direct_args(["one", "two", "three"])
      assert_equal ["one", "two", "three"], options.positional
    end
  end

  describe ".parse_tunnel_args" do
    it "parses -l, -p, -i and the host" do
      host, port, user, identity = AgeSh::CopyCLI.parse_tunnel_args(
        ["-l", "bob", "-p", "2222", "-i", "/tmp/id", "example.com"])

      assert_equal "example.com", host
      assert_equal 2222, port
      assert_equal "bob", user
      assert_equal "/tmp/id", identity
    end

    it "splits user@host" do
      host, _port, user, _identity = AgeSh::CopyCLI.parse_tunnel_args(["bob@example.com"])
      assert_equal "example.com", host
      assert_equal "bob", user
    end

    it "reads a port from a host:port operand" do
      host, port, _user, _identity = AgeSh::CopyCLI.parse_tunnel_args(["bob@example.com:2299"])
      assert_equal "example.com", host
      assert_equal 2299, port
    end

    it "unwraps a bracketed IPv6 host with a port" do
      host, port, _user, _identity = AgeSh::CopyCLI.parse_tunnel_args(["[::1]:2299"])
      assert_equal "::1", host
      assert_equal 2299, port
    end

    it "rejects a host:port operand whose suffix is not a port" do
      assert_raises(AgeSh::UsageError) do
        AgeSh::CopyCLI.parse_tunnel_args(["example.com:http"])
      end
    end

    it "rejects a second host operand instead of silently overriding the first" do
      assert_raises(AgeSh::UsageError) do
        AgeSh::CopyCLI.parse_tunnel_args(["first.example.com", "second.example.com"])
      end
    end

    it "rejects a bad -p instead of falling back to the default port" do
      ["abc", "0", "65536", ""].each do |value|
        assert_raises(AgeSh::UsageError) do
          AgeSh::CopyCLI.parse_tunnel_args(["-p", value, "example.com"])
        end
      end
    end

    it "rejects a trailing -p with no value" do
      assert_raises(AgeSh::UsageError) { AgeSh::CopyCLI.parse_tunnel_args(["example.com", "-p"]) }
    end

    it "rejects a trailing -l or -i with no value" do
      assert_raises(AgeSh::UsageError) { AgeSh::CopyCLI.parse_tunnel_args(["-l"]) }
      assert_raises(AgeSh::UsageError) { AgeSh::CopyCLI.parse_tunnel_args(["-i"]) }
    end
  end

  describe ".parse_direct_args port validation" do
    it "keeps a valid -p" do
      options = AgeSh::CopyCLI.parse_direct_args(["-p", "2202", "src", "host:dst"])
      assert_equal 2202, options.port
    end

    it "rejects a bad -p instead of falling back to the default port" do
      ["abc", "0", "65536", ""].each do |value|
        assert_raises(AgeSh::UsageError) do
          AgeSh::CopyCLI.parse_direct_args(["-p", value, "src", "host:dst"])
        end
      end
    end

    it "rejects a trailing -p with no value" do
      assert_raises(AgeSh::UsageError) { AgeSh::CopyCLI.parse_direct_args(["src", "host:dst", "-p"]) }
    end
  end

  describe ".split_remote_command" do
    it "splits the command line at the first bare --" do
      head, remote = AgeSh::CopyCLI.split_remote_command(
        ["-l", "bob", "host", "--", "rsync", "--debug"])

      assert_equal ["-l", "bob", "host"], head
      assert_equal ["rsync", "--debug"], remote
    end

    it "reports no remote command when there is no --" do
      head, remote = AgeSh::CopyCLI.split_remote_command(["src", "host:dst"])

      assert_equal ["src", "host:dst"], head
      assert_nil remote
    end
  end

  describe ".tunnel_invocation" do
    it "recognises rsync's --rsh invocation" do
      head, remote = AgeSh::CopyCLI.split_remote_command(
        ["-l", "bob", "-p", "2222", "host", "rsync", "--server", "--sender", "."])
      invocation = AgeSh::CopyCLI.tunnel_invocation(head, remote)

      assert_equal ["-l", "bob", "-p", "2222", "host"], invocation.try(&.flags)
      assert_equal ["rsync", "--server", "--sender", "."], invocation.try(&.command)
    end

    it "recognises an explicit -- tunnel" do
      head, remote = AgeSh::CopyCLI.split_remote_command(
        ["-l", "bob", "host", "--", "rsync", "--server", ".", "/tmp/a b"])
      invocation = AgeSh::CopyCLI.tunnel_invocation(head, remote)

      assert_equal ["-l", "bob", "host"], invocation.try(&.flags)
      assert_equal ["rsync", "--server", ".", "/tmp/a b"], invocation.try(&.command)
    end

    it "keeps a trailing flag out of tunnel mode" do
      head, remote = AgeSh::CopyCLI.split_remote_command(["src", "host:dst", "-v"])

      assert_nil AgeSh::CopyCLI.tunnel_invocation(head, remote)
    end

    it "keeps a colon inside the remote path out of tunnel mode" do
      head, remote = AgeSh::CopyCLI.split_remote_command(["src", "host:/tmp/a:b"])

      assert_nil AgeSh::CopyCLI.tunnel_invocation(head, remote)
    end

    it "keeps a destination without a colon out of tunnel mode" do
      head, remote = AgeSh::CopyCLI.split_remote_command(["src", "dst"])

      assert_nil AgeSh::CopyCLI.tunnel_invocation(head, remote)
    end

    it "does not treat an ssh-style command that rsync did not start as a tunnel" do
      head, remote = AgeSh::CopyCLI.split_remote_command(["host", "uptime"])

      assert_nil AgeSh::CopyCLI.tunnel_invocation(head, remote)
    end

    it "does not let a value option's value become the host of a direct copy" do
      # Regression for #129: `--exclude foo ./dir/rsync host:dest` read `foo`
      # as the host and `./dir/rsync` as the remote command, misrouting the
      # copy into a tunnel.
      head, remote = AgeSh::CopyCLI.split_remote_command(
        ["--exclude", "foo", "./dir/rsync", "host:dest"])

      assert_nil AgeSh::CopyCLI.tunnel_invocation(head, remote)
      assert_equal ["./dir/rsync", "host:dest"],
        AgeSh::CopyCLI.parse_direct_args(head).positional
    end

    it "does not take a value option's value for the host when the tail shapes a tunnel" do
      # Without consuming the value, the host would be "pat" and the tail
      # `rsync --server .` would shape a tunnel to the wrong host.
      head, remote = AgeSh::CopyCLI.split_remote_command(
        ["--include", "pat", "rsync", "--server", "."])

      assert_nil AgeSh::CopyCLI.tunnel_invocation(head, remote)
    end

    it "keeps a path named rsync out of tunnel mode without the --server shape" do
      # A local source or destination named rsync is not an --rsh invocation:
      # the remote command rsync builds is always `rsync --server ...`.
      [["src", "rsync"], ["src", "./rsync", "dst"]].each do |args|
        head, remote = AgeSh::CopyCLI.split_remote_command(args)

        assert_nil AgeSh::CopyCLI.tunnel_invocation(head, remote),
          "#{args.join(" ")} misrouted into a tunnel"
      end
    end

    it "recognises the tunnel only when --server follows the rsync program" do
      head, remote = AgeSh::CopyCLI.split_remote_command(["host", "rsync", "--fake-server", "."])

      assert_nil AgeSh::CopyCLI.tunnel_invocation(head, remote)

      head, remote = AgeSh::CopyCLI.split_remote_command(
        ["-l", "bob", "host", "/usr/bin/rsync", "--server", "--sender", "."])
      invocation = AgeSh::CopyCLI.tunnel_invocation(head, remote)

      assert_equal ["-l", "bob", "host"], invocation.try(&.flags)
      assert_equal ["/usr/bin/rsync", "--server", "--sender", "."], invocation.try(&.command)
    end
  end

  describe ".rsh_quote" do
    it "wraps a plain word in single quotes" do
      assert_equal "'/usr/bin/age-cp'", AgeSh::CopyCLI.rsh_quote("/usr/bin/age-cp")
    end

    it "keeps a path with spaces one word" do
      assert_equal "'/home/a b/age-cp'", AgeSh::CopyCLI.rsh_quote("/home/a b/age-cp")
    end

    it "doubles an embedded single quote, as rsync expects" do
      assert_equal "'/home/o''brien/age-cp'", AgeSh::CopyCLI.rsh_quote("/home/o'brien/age-cp")
    end
  end

  describe ".split_direct_destination" do
    it "splits user, host and path" do
      destination = AgeSh::CopyCLI.split_direct_destination("bob", "user@host:/tmp/dst")

      assert_equal "user", destination.try(&.username)
      assert_equal "host", destination.try(&.host)
      assert_equal "/tmp/dst", destination.try(&.remote_path)
    end

    it "keeps the default user when the destination has none" do
      destination = AgeSh::CopyCLI.split_direct_destination("bob", "host:/tmp/dst")

      assert_equal "bob", destination.try(&.username)
      assert_equal "host", destination.try(&.host)
      assert_equal "/tmp/dst", destination.try(&.remote_path)
    end

    it "keeps an @ inside the path" do
      destination = AgeSh::CopyCLI.split_direct_destination("bob", "host:/tmp/a@b")

      assert_equal "bob", destination.try(&.username)
      assert_equal "host", destination.try(&.host)
      assert_equal "/tmp/a@b", destination.try(&.remote_path)
    end

    it "keeps a colon inside the path" do
      destination = AgeSh::CopyCLI.split_direct_destination("bob", "host:/tmp/a:b")

      assert_equal "host", destination.try(&.host)
      assert_equal "/tmp/a:b", destination.try(&.remote_path)
    end

    it "unwraps a bracketed IPv6 host" do
      destination = AgeSh::CopyCLI.split_direct_destination("bob", "bob@[::1]:/tmp/dst")

      assert_equal "bob", destination.try(&.username)
      assert_equal "::1", destination.try(&.host)
      assert_equal "/tmp/dst", destination.try(&.remote_path)
    end

    it "returns nil when the destination has no host:path split" do
      assert_nil AgeSh::CopyCLI.split_direct_destination("bob", "dst")
      assert_nil AgeSh::CopyCLI.split_direct_destination("bob", "/tmp/dst")
      assert_nil AgeSh::CopyCLI.split_direct_destination("bob", ":dst")
    end
  end
end

describe "age-cp strict host keys" do
  it "reads the flag in direct mode" do
    assert AgeSh::CopyCLI.parse_direct_args(["--strict-host-keys", "a", "b"]).strict?
    refute AgeSh::CopyCLI.parse_direct_args(["a", "b"]).strict?
    assert_equal ["a", "b"], AgeSh::CopyCLI.parse_direct_args(["--strict-host-keys", "a", "b"]).positional
  end

  it "honours the strict environment variable in direct mode" do
    ENV["AGESH_STRICT_HOST_KEYS"] = "1"
    begin
      assert AgeSh::CopyCLI.parse_direct_args(["a", "b"]).strict?
    ensure
      ENV.delete("AGESH_STRICT_HOST_KEYS")
    end
  end

  it "leaves direct mode off when the strict environment variable says off" do
    ["", "0", "false", "no", "off"].each do |value|
      ENV["AGESH_STRICT_HOST_KEYS"] = value
      begin
        refute AgeSh::CopyCLI.parse_direct_args(["a", "b"]).strict?
      ensure
        ENV.delete("AGESH_STRICT_HOST_KEYS")
      end
    end
  end

  it "reads the flag or the environment in tunnel mode" do
    assert AgeSh::CopyCLI.strict_host_keys?(["--strict-host-keys", "host"])
    refute AgeSh::CopyCLI.strict_host_keys?(["host"])
    ENV["AGESH_STRICT_HOST_KEYS"] = "1"
    begin
      assert AgeSh::CopyCLI.strict_host_keys?(["host"])
    ensure
      ENV.delete("AGESH_STRICT_HOST_KEYS")
    end
  end

  it "refuses an unknown option in tunnel mode, such as a misspelt strict flag" do
    ["--strict-host-key", "--identify=/tmp/key", "-x"].each do |option|
      err = assert_raises(AgeSh::UsageError) { AgeSh::CopyCLI.parse_tunnel_args([option, "host"]) }
      assert_includes err.message.to_s, option
    end
    assert_equal "host", AgeSh::CopyCLI.parse_tunnel_args(["--strict-host-keys", "host"])[0]
  end

  it "takes the long options in both spellings and both modes" do
    expected = {"host", 2222, "bob", "/tmp/key"}
    assert_equal expected, AgeSh::CopyCLI.parse_tunnel_args(["--login=bob", "--port=2222", "--identity=/tmp/key", "host"])
    assert_equal expected, AgeSh::CopyCLI.parse_tunnel_args(["--login", "bob", "--port", "2222", "--identity", "/tmp/key", "host"])

    options = AgeSh::CopyCLI.parse_direct_args(["--port=2222", "--identity=/tmp/key", "--bwlimit=1M", "a", "b"])
    assert_equal 2222, options.port
    assert_equal "/tmp/key", options.identity
    assert_equal 1024_i64 * 1024, options.core.bwlimit
    assert_raises(AgeSh::UsageError) { AgeSh::CopyCLI.parse_direct_args(["--port=nope", "a", "b"]) }
  end

  it "finds the host after a long option in an rsync invocation" do
    invocation = AgeSh::CopyCLI.tunnel_invocation(["--port", "2222", "host", "rsync", "--server"], nil)
    refute_nil invocation
    assert_equal ["--port", "2222", "host"], invocation.try(&.flags)
  end

  it "does not need USER when the command line names the remote user" do
    previous = ENV["USER"]?
    ENV.delete("USER")
    begin
      assert_equal "bob", AgeSh::CopyCLI.parse_direct_args(["-l", "bob", "a", "host:b"]).username
      destination = AgeSh::CopyCLI.split_direct_destination("", "alice@host:b")
      assert_equal "alice", destination.try(&.username)
    ensure
      ENV["USER"] = previous if previous
    end
  end
end
