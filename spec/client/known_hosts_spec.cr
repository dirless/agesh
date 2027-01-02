require "file_utils"
require "../support/minitest_helper"

private def with_known_hosts(&block : String ->) : Nil
  dir = File.tempname("agesh-known-hosts-spec")
  # 0700 so the ownership check does not depend on the machine's umask.
  Dir.mkdir_p(dir, mode: 0o700)
  begin
    block.call(File.join(dir, "known_hosts"))
  ensure
    FileUtils.rm_rf(dir)
  end
end

private def with_known_hosts_env(value : String, &block : ->) : Nil
  original = ENV["AGESH_KNOWN_HOSTS"]?
  begin
    ENV["AGESH_KNOWN_HOSTS"] = value
    block.call
  ensure
    if original
      ENV["AGESH_KNOWN_HOSTS"] = original
    else
      ENV.delete("AGESH_KNOWN_HOSTS")
    end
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

  it "records and finds a full 1959 character post-quantum public key" do
    with_known_hosts do |path|
      known = AgeSh::Client::KnownHosts.new(path)
      key = spec_host_key.public_key
      assert_equal 1959, key.size
      known.record("example.com", 2202, key)
      known.record("other.example", 2202, key)

      assert_equal key, known.lookup("example.com", 2202)
      assert_equal key, known.lookup("other.example", 2202)
      assert_equal "example.com:2202 #{key}\nother.example:2202 #{key}\n", File.read(path)

      # The same key again is a no-op; a different one is refused.
      known.record("example.com", 2202, key)
      assert_raises(AgeSh::Error) { known.record("example.com", 2202, spec_host_key.public_key) }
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

  # A hand-added pin in a spelling `label_for` never writes would be dead:
  # the lookup would find nothing and first contact would fall back to TOFU.
  it "matches a bracketed hostname that has no colon" do
    with_known_hosts do |path|
      File.write(path, "[example.com]:2202 age1pinned\n")
      File.chmod(path, 0o600)

      known = AgeSh::Client::KnownHosts.new(path)
      assert_equal "age1pinned", known.lookup("example.com", 2202)
      assert_nil known.lookup("example.com", 2222)

      # Recording the same key leaves the line alone; a different one is refused.
      known.record("example.com", 2202, "age1pinned")
      assert_equal "[example.com]:2202 age1pinned\n", File.read(path)
      assert_raises(AgeSh::Client::KnownHosts::Error) do
        known.record("example.com", 2202, "age1other")
      end
    end
  end

  it "matches a zero-padded port against the canonical port" do
    with_known_hosts do |path|
      File.write(path, "example.com:02202 age1pinned\n")
      File.chmod(path, 0o600)

      known = AgeSh::Client::KnownHosts.new(path)
      assert_equal "age1pinned", known.lookup("example.com", 2202)
      assert_nil known.lookup("example.com", 2222)

      known.record("example.com", 2202, "age1pinned")
      assert_equal "example.com:02202 age1pinned\n", File.read(path)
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

  it "keeps the pin on a line with a trailing comment" do
    with_known_hosts do |path|
      File.write(path, "example.com:2202 age1pinned # build box\n" \
                       "other.example:2202\tage1other\t#tagged\n")
      File.chmod(path, 0o600)

      known = AgeSh::Client::KnownHosts.new(path)
      assert_equal "age1pinned", known.lookup("example.com", 2202)
      assert_equal "age1other", known.lookup("other.example", 2202)
    end
  end

  # Skipping a line it cannot parse would make a pinned host look new.
  it "refuses a malformed line instead of skipping it" do
    with_known_hosts do |path|
      known = AgeSh::Client::KnownHosts.new(path)
      [
        "example.com:2202",
        "example.com:2202 age1pinned build box",
        "example.com:2202,age1pinned",
        "example.com age1pinned",
        "[::1] age1pinned",
        "example.com 2202 # age1pinned",
        "example.com:2202 age1a\rother.example:2202 age1b",
      ].each do |line|
        File.write(path, "# pins\n#{line}\n")
        File.chmod(path, 0o600)

        error = assert_raises(AgeSh::Error) { known.lookup("example.com", 2202) }
        assert_includes error.message.to_s, "#{path} line 2"
      end
    end
  end

  it "refuses a malformed line that follows the matching entry" do
    with_known_hosts do |path|
      File.write(path, "example.com:2202 age1pinned\ngarbage\n")
      File.chmod(path, 0o600)

      known = AgeSh::Client::KnownHosts.new(path)
      assert_raises(AgeSh::Error) { known.lookup("example.com", 2202) }
    end
  end

  it "keeps the pin on the first line of a file with a BOM and CRLF endings" do
    with_known_hosts do |path|
      File.write(path, "﻿example.com:2202 age1pinned\r\nother.example:2202 age1other\r\n")
      File.chmod(path, 0o600)

      known = AgeSh::Client::KnownHosts.new(path)
      assert_equal "age1pinned", known.lookup("example.com", 2202)
      assert_equal "age1other", known.lookup("other.example", 2202)
    end
  end

  it "does not merge a new pin into a last line that lacks a newline" do
    with_known_hosts do |path|
      File.write(path, "a.example:2202 age1a # no newline")
      File.chmod(path, 0o600)

      known = AgeSh::Client::KnownHosts.new(path)
      known.record("b.example", 2202, "age1b")
      assert_equal "age1a", known.lookup("a.example", 2202)
      assert_equal "age1b", known.lookup("b.example", 2202)
    end
  end

  it "refuses a pin line that is not valid UTF-8" do
    with_known_hosts do |path|
      File.write(path, Bytes[0xff, 0xfe, 'a'.ord, 0, '\n'.ord, 0])
      File.chmod(path, 0o600)

      known = AgeSh::Client::KnownHosts.new(path)
      assert_raises(AgeSh::Error) { known.lookup("example.com", 2202) }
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

  # A stale or generated giant pin file must cost a clean error, not a
  # multi-gigabyte read on every connection and every pin.
  it "refuses a pin file larger than the cap" do
    with_known_hosts do |path|
      known = AgeSh::Client::KnownHosts.new(path)
      cap = AgeSh::Client::KnownHosts::MAX_FILE_BYTES

      # Exactly at the cap is accepted: one comment line padded to the byte.
      File.write(path, "#{'#' + "a" * (cap - 2)}\n")
      File.chmod(path, 0o600)
      assert_nil known.lookup("example.com", 2202)

      # One byte over the cap is a clean "too large" error, not a full read.
      File.write(path, "#{'#' + "a" * (cap - 1)}\n")
      File.chmod(path, 0o600)
      error = assert_raises(AgeSh::Error) { known.lookup("example.com", 2202) }
      assert_includes error.message.to_s, "larger than"
      assert_includes error.message.to_s, path

      # Recording refuses to rewrite an over-cap file either, and leaves it as it is.
      error = assert_raises(AgeSh::Error) { known.record("example.com", 2202, "age1new") }
      assert_includes error.message.to_s, "larger than"
      assert_equal cap + 1, File.size(path)
    end
  end

  # `record` must not push the file past the cap `read_verified` enforces: one
  # more pin near the limit would make every later lookup for every host raise
  # until the file is edited by hand.
  it "refuses a pin that would push the file past the cap" do
    with_known_hosts do |path|
      known = AgeSh::Client::KnownHosts.new(path)
      cap = AgeSh::Client::KnownHosts::MAX_FILE_BYTES

      # Under the cap on its own, with only a few bytes of room left, so the
      # new pin line would tip the file over.
      File.write(path, "#{'#' + "a" * (cap - 8)}\n")
      File.chmod(path, 0o600)
      assert_nil known.lookup("example.com", 2202)

      error = assert_raises(AgeSh::Error) { known.record("example.com", 2202, "age1new") }
      assert_includes error.message.to_s, "larger than"
      assert_includes error.message.to_s, path

      # The refused write left the file alone, and lookups still work.
      assert_equal cap - 6, File.size(path)
      assert_nil known.lookup("other.example", 2202)
    end
  end

  # Another local user who can write the pin file, or the directory holding it,
  # can choose which server key this client trusts, so both are refused instead
  # of quietly used.
  it "refuses a pin file that is a symlink" do
    with_known_hosts do |path|
      target = File.join(File.dirname(path), "elsewhere")
      File.write(target, "example.com:2202 age1attacker\n")
      File.chmod(target, 0o600)
      File.symlink(target, path)

      known = AgeSh::Client::KnownHosts.new(path)
      error = assert_raises(AgeSh::Error) { known.lookup("example.com", 2202) }
      assert_includes error.message.to_s, "symbolic link"
      assert_includes error.message.to_s, path

      # Recording would follow the same link, so it is refused too.
      error = assert_raises(AgeSh::Error) { known.record("other.example", 2202, "age1new") }
      assert_includes error.message.to_s, "symbolic link"
      assert_equal "example.com:2202 age1attacker\n", File.read(target)
    end
  end

  it "refuses a pin file inside a group or world writable directory" do
    with_known_hosts do |path|
      known = AgeSh::Client::KnownHosts.new(path)
      known.record("example.com", 2202, "age1first")
      File.chmod(File.dirname(path), 0o777)

      error = assert_raises(AgeSh::Error) { known.lookup("example.com", 2202) }
      assert_includes error.message.to_s, "writable"

      error = assert_raises(AgeSh::Error) { known.record("other.example", 2202, "age1new") }
      assert_includes error.message.to_s, "writable"
    end
  end

  # An ancestor of the pin directory can swap that directory — and the pin file
  # inside it — behind the checks on the directory itself, so the whole chain
  # up to the root is checked, as in `Server::HostKey`.
  it "refuses a pin file in a group or world writable directory above the pin directory" do
    with_known_hosts do |path|
      dir = File.dirname(path)
      inner = File.join(dir, "age")
      Dir.mkdir(inner, 0o700)
      pin = File.join(inner, "known_hosts")
      known = AgeSh::Client::KnownHosts.new(pin)
      File.chmod(dir, 0o777)

      error = assert_raises(AgeSh::Error) { known.record("example.com", 2202, "age1first") }
      assert_includes error.message.to_s, "writable"

      File.write(pin, "example.com:2202 age1first\n")
      File.chmod(pin, 0o600)
      error = assert_raises(AgeSh::Error) { known.lookup("example.com", 2202) }
      assert_includes error.message.to_s, "writable"
    end
  end

  # A sticky directory on the way up (like /tmp) stops another user renaming or
  # replacing the entry, so it is allowed even when it is world writable.
  it "allows a sticky directory on the way up, as /tmp does" do
    with_known_hosts do |path|
      dir = File.dirname(path)
      sticky = File.join(dir, "sticky")
      Dir.mkdir(sticky, 0o700)
      File.chmod(sticky, 0o1777)
      inner = File.join(sticky, "age")
      Dir.mkdir(inner, 0o700)
      known = AgeSh::Client::KnownHosts.new(File.join(inner, "known_hosts"))

      known.record("example.com", 2202, "age1first")
      assert_equal "age1first", known.lookup("example.com", 2202)
    end
  end

  # A file owned by another user can be rewritten by them at any time. Only root
  # can create one, so the rule itself is checked directly here; the end-to-end
  # path uses the same check.
  it "trusts only this user and root as the owner of a pin file" do
    with_known_hosts do |path|
      known = AgeSh::Client::KnownHosts.new(path)
      known.record("example.com", 2202, "age1first")
      info = File.info(path)

      assert AgeSh::Client::SafePath.trusted_owner?(info)

      foreign_uid = LibC.getuid.to_i32 + 1
      refute AgeSh::Client::SafePath.trusted_owner?(info, foreign_uid)
      error = assert_raises(AgeSh::Error) do
        AgeSh::Client::SafePath.check_file(info, path, "known_hosts", foreign_uid)
      end
      assert_includes error.message.to_s, "owned by uid"
    end
  end

  it "replaces the pin file atomically instead of appending to a link" do
    with_known_hosts do |path|
      known = AgeSh::Client::KnownHosts.new(path)
      known.record("example.com", 2202, "age1first")
      known.record("other.example", 2202, "age1second")

      # The rewrite leaves no temporary file behind and keeps the mode private.
      assert_equal ["known_hosts", "known_hosts.lock"], Dir.children(File.dirname(path)).sort
      assert_equal 0o600, File.info("#{path}.lock").permissions.value & 0o777
      assert_equal 0o600, File.info(path).permissions.value & 0o777
    end
  end

  # Two first contacts can both find no pin, and only then take turns to record.
  it "leaves the file alone when the host already has the same key" do
    with_known_hosts do |path|
      content = "# pins\nExample.COM.:2202 age1first # from a colleague"
      File.write(path, content)
      File.chmod(path, 0o600)

      known = AgeSh::Client::KnownHosts.new(path)
      known.record("example.com", 2202, "age1first")
      assert_equal content, File.read(path)
    end
  end

  it "refuses to record a second key for a pinned host" do
    with_known_hosts do |path|
      known = AgeSh::Client::KnownHosts.new(path)
      known.record("example.com", 2202, "age1first")

      error = assert_raises(AgeSh::Client::KnownHosts::Error) do
        known.record("EXAMPLE.com.", 2202, "age1second")
      end
      assert_includes error.message.to_s, "example.com:2202"
      assert_includes error.message.to_s, "does not match"
      assert_includes error.message.to_s, path
      assert_equal "example.com:2202 age1first\n", File.read(path)
    end
  end

  # A label that does not round-trip through the parser would poison every
  # later lookup — whitespace splits the pin line into fields that no longer
  # parse — or bind nothing at all, when a leading `#` turns the line into a
  # comment. Both are refused at record time, before anything is written.
  it "refuses a host whose label would not round-trip through the parser" do
    with_known_hosts do |path|
      known = AgeSh::Client::KnownHosts.new(path)
      known.record("example.com", 2202, "age1first")
      before = File.read(path)

      ["a b", "#x", "tab\there", "new\nline", "ctrl\u0001", "a]b"].each do |host|
        error = assert_raises(AgeSh::Client::KnownHosts::Error) do
          known.record(host, 2202, "age1bad")
        end
        assert_includes error.message.to_s, "cannot be recorded"
      end

      # The refused writes left the file alone, and unrelated lookups still work.
      assert_equal before, File.read(path)
      assert_equal "age1first", known.lookup("example.com", 2202)
    end
  end

  it "refuses an unrecordable host without creating the pin file" do
    with_known_hosts do |path|
      known = AgeSh::Client::KnownHosts.new(path)
      assert_raises(AgeSh::Client::KnownHosts::Error) do
        known.record("a b", 2202, "age1bad")
      end
      refute File.exists?(path)
    end
  end

  # The bracketed IPv6 label must survive the round-trip check like any other.
  it "records and looks up a bracketed IPv6 label with a zone" do
    with_known_hosts do |path|
      known = AgeSh::Client::KnownHosts.new(path)
      known.record("fe80::a%Eth0", 2202, "age1v6")

      assert_equal "[fe80::a%Eth0]:2202 age1v6\n", File.read(path)
      assert_equal "age1v6", known.lookup("fe80::a%Eth0", 2202)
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

  it "expands ~ in AGESH_KNOWN_HOSTS" do
    with_known_hosts_env("~/.age/work_hosts") do
      assert_equal File.expand_path("~/.age/work_hosts", home: true),
        AgeSh::Client::KnownHosts.default_path
    end
  end

  it "resolves a relative AGESH_KNOWN_HOSTS against the working directory" do
    with_known_hosts_env("relative/work_hosts") do
      path = AgeSh::Client::KnownHosts.default_path
      assert_equal File.expand_path("relative/work_hosts"), path
      assert path.starts_with?("#{Dir.current}#{File::SEPARATOR}")
    end
  end

  it "resolves the same file for agesh and age-cp" do
    with_known_hosts_env("~/.age/work_hosts") do
      expected = File.expand_path("~/.age/work_hosts", home: true)
      assert_equal expected, AgeSh::Client::KnownHosts.default_path
      assert_equal expected, AgeSh::Client::ArgParser.parse(["alice@example.com"]).known_hosts_file
    end
  end

  it "refuses a FIFO without waiting for a writer" do
    with_known_hosts do |path|
      assert_equal 0, LibC.mkfifo(path, 0o600)
      known = AgeSh::Client::KnownHosts.new(path)
      error = assert_raises(AgeSh::Error) { known.lookup("example.com", 2202) }
      assert_includes error.message.to_s, "not a regular file"
    end
  end

  # Without a lock, two clients pinning at once both rewrite the file they read,
  # and one pin is lost.
  it "waits for the lock before it rewrites the pin file" do
    with_known_hosts do |path|
      known = AgeSh::Client::KnownHosts.new(path)
      done = Channel(Exception?).new(1)

      File.open("#{path}.lock", "w", perm: 0o600) do |lock|
        lock.flock_exclusive do
          spawn do
            known.record("b.example", 2202, "age1b")
            done.send(nil)
          rescue ex
            done.send(ex)
          end
          select
          when done.receive
            flunk "record did not wait for the lock"
          when timeout(200.milliseconds)
          end
          # What the holder of the lock writes must survive the waiting record.
          File.write(path, "a.example:2202 age1a\n", perm: 0o600)
        end
      end

      assert_nil done.receive
      assert_equal "age1a", known.lookup("a.example", 2202)
      assert_equal "age1b", known.lookup("b.example", 2202)
    end
  end

  it "refuses a lock file that is a symlink, without creating its target" do
    with_known_hosts do |path|
      target = File.join(File.dirname(path), "elsewhere")
      File.symlink(target, "#{path}.lock")

      known = AgeSh::Client::KnownHosts.new(path)
      error = assert_raises(AgeSh::Error) { known.record("example.com", 2202, "age1new") }
      assert_includes error.message.to_s, "symbolic link"
      refute File.exists?(target)
      refute File.exists?(path)
    end
  end

  it "refuses a group or world writable lock file and a FIFO in its place" do
    with_known_hosts do |path|
      known = AgeSh::Client::KnownHosts.new(path)
      lock = "#{path}.lock"

      File.write(lock, "")
      File.chmod(lock, 0o666)
      error = assert_raises(AgeSh::Error) { known.record("example.com", 2202, "age1new") }
      assert_includes error.message.to_s, "group or world writable"

      File.delete(lock)
      assert_equal 0, LibC.mkfifo(lock, 0o600)
      error = assert_raises(AgeSh::Error) { known.record("example.com", 2202, "age1new") }
      assert_includes error.message.to_s, "not a regular file"
      refute File.exists?(path)
    end
  end

  it "treats case and a trailing dot as the same host" do
    with_known_hosts do |path|
      known = AgeSh::Client::KnownHosts.new(path)
      known.record("Example.COM.", 2202, "age1pinned")

      assert_equal "example.com:2202 age1pinned\n", File.read(path)
      ["example.com", "EXAMPLE.com", "example.com.", "Example.Com."].each do |host|
        assert_equal "age1pinned", known.lookup(host, 2202)
      end
    end
  end

  it "still matches pins recorded with mixed case or a trailing dot" do
    with_known_hosts do |path|
      File.write(path, "Build.Example.com:2202 age1mixed\n" \
                       "dotted.example.:2202 age1dotted\n" \
                       "[FE80::A%Eth0]:2202 age1v6\n", perm: 0o600)
      File.chmod(path, 0o600)

      known = AgeSh::Client::KnownHosts.new(path)
      assert_equal "age1mixed", known.lookup("Build.Example.com", 2202)
      assert_equal "age1mixed", known.lookup("build.example.com", 2202)
      assert_equal "age1dotted", known.lookup("dotted.example.", 2202)
      assert_equal "age1dotted", known.lookup("dotted.example", 2202)
      assert_equal "age1v6", known.lookup("fe80::a%Eth0", 2202)
      # An interface name is case sensitive, so the zone is compared as written.
      assert_nil known.lookup("fe80::a%eth0", 2202)
    end
  end

  # Two identical pins for one host are redundant but harmless, in any spelling
  # that normalises to the same label.
  it "accepts duplicate identical pins" do
    with_known_hosts do |path|
      File.write(path, "example.com:2202 age1pinned # first\n" \
                       "EXAMPLE.com.:2202 age1pinned # second\n", perm: 0o600)

      known = AgeSh::Client::KnownHosts.new(path)
      assert_equal "age1pinned", known.lookup("example.com", 2202)

      # Recording the same key still leaves the file alone.
      known.record("example.com", 2202, "age1pinned")
      assert_equal 2, File.read_lines(path).size
    end
  end

  # A second pin for the same host with a different key is a conflict: keeping
  # only the first would silently trust one of two keys that cannot both be
  # right, so the file is refused instead.
  it "refuses duplicate conflicting pins for the same host" do
    with_known_hosts do |path|
      File.write(path, "example.com:2202 age1first\n" \
                       "[example.com]:2202 age1second\n" \
                       "other.example:2202 age1other\n", perm: 0o600)

      known = AgeSh::Client::KnownHosts.new(path)
      error = assert_raises(AgeSh::Client::KnownHosts::Error) do
        known.lookup("example.com", 2202)
      end
      assert_includes error.message.to_s, "#{path} line 2"
      assert_includes error.message.to_s, "example.com:2202"

      # The conflict is confined to the label it names; another host resolves.
      assert_equal "age1other", known.lookup("other.example", 2202)

      # And recording refuses to rewrite a file with a conflict in it.
      before = File.read(path)
      assert_raises(AgeSh::Client::KnownHosts::Error) do
        known.record("example.com", 2202, "age1first")
      end
      assert_equal before, File.read(path)
    end
  end

  # Split on LF only, a CR-only file starting with "#" would be one long comment.
  it "refuses a bare CR instead of ignoring the pins behind it" do
    with_known_hosts do |path|
      known = AgeSh::Client::KnownHosts.new(path)
      {
        "# pins\rexample.com:2202 age1pinned\r"   => 1,
        "# pins\nexample.com:2202 age1pinned\r"   => 2,
        "# pins\r\n# old\rexample.com:2202 k\r\n" => 2,
      }.each do |content, line|
        File.write(path, content)
        File.chmod(path, 0o600)

        error = assert_raises(AgeSh::Error) { known.lookup("example.com", 2202) }
        assert_includes error.message.to_s, "#{path} line #{line}"
        assert_includes error.message.to_s, "carriage return"
        assert_raises(AgeSh::Error) { known.record("b.example", 2202, "age1b") }
        assert_equal content, File.read(path)
      end
    end
  end
end
