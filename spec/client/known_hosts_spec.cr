require "file_utils"
require "../support/minitest_helper"

private def with_known_hosts(&block : String ->) : Nil
  dir = File.tempname("agesh-known-hosts-spec")
  Dir.mkdir_p(dir)
  begin
    block.call(File.join(dir, "known_hosts"))
  ensure
    FileUtils.rm_rf(dir)
  end
end

describe AgeSh::Client::KnownHosts do
  it "returns nil for a host that was never seen" do
    with_known_hosts do |path|
      known = AgeSh::Client::KnownHosts.new(path)
      assert_nil known.lookup("example.com", 2202)
    end
  end

  it "records a key on first contact and finds it again" do
    with_known_hosts do |path|
      known = AgeSh::Client::KnownHosts.new(path)
      known.record("example.com", 2202, "age1first")

      assert_equal "age1first", known.lookup("example.com", 2202)
      assert_equal 0o600, File.info(path).permissions.value & 0o777
    end
  end

  it "keeps hosts and ports apart" do
    with_known_hosts do |path|
      known = AgeSh::Client::KnownHosts.new(path)
      known.record("example.com", 2202, "age1first")
      known.record("example.com", 2222, "age1second")
      known.record("other.example", 2202, "age1third")

      assert_equal "age1first", known.lookup("example.com", 2202)
      assert_equal "age1second", known.lookup("example.com", 2222)
      assert_equal "age1third", known.lookup("other.example", 2202)
    end
  end

  it "brackets an IPv6 host so the port stays unambiguous" do
    with_known_hosts do |path|
      known = AgeSh::Client::KnownHosts.new(path)
      known.record("::1", 2202, "age1v6")

      assert_equal "age1v6", known.lookup("::1", 2202)
      assert_includes File.read(path), "[::1]:2202 age1v6"
    end
  end

  it "ignores blank lines and comments" do
    with_known_hosts do |path|
      File.write(path, "# a pinned host\n\nexample.com:2202 age1pinned\n")
      File.chmod(path, 0o600)

      known = AgeSh::Client::KnownHosts.new(path)
      assert_equal "age1pinned", known.lookup("example.com", 2202)
    end
  end

  it "refuses a group or world writable known_hosts file" do
    with_known_hosts do |path|
      known = AgeSh::Client::KnownHosts.new(path)
      known.record("example.com", 2202, "age1first")
      File.chmod(path, 0o666)

      # Another local user could add their own key here, which would defeat the
      # pin, so the file is refused instead of trusted.
      error = assert_raises(AgeSh::Error) do
        known.lookup("example.com", 2202)
      end
      assert_includes error.message.to_s, "group or world writable"
    end
  end

  it "appends without dropping existing entries" do
    with_known_hosts do |path|
      known = AgeSh::Client::KnownHosts.new(path)
      known.record("a.example", 2202, "age1a")
      known.record("b.example", 2202, "age1b")

      lines = File.read_lines(path).reject(&.empty?)
      assert_equal 2, lines.size
      assert_equal "age1a", known.lookup("a.example", 2202)
      assert_equal "age1b", known.lookup("b.example", 2202)
    end
  end

  it "defaults to ~/.age/known_hosts unless the environment overrides it" do
    original = ENV["AGESH_KNOWN_HOSTS"]?
    begin
      ENV["AGESH_KNOWN_HOSTS"] = "/tmp/agesh-test-known-hosts"
      assert_equal "/tmp/agesh-test-known-hosts", AgeSh::Client::KnownHosts.default_path

      ENV.delete("AGESH_KNOWN_HOSTS")
      assert_equal File.expand_path("~/.age/known_hosts", home: true), AgeSh::Client::KnownHosts.default_path
    ensure
      if original
        ENV["AGESH_KNOWN_HOSTS"] = original
      else
        ENV.delete("AGESH_KNOWN_HOSTS")
      end
    end
  end
end
