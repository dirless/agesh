require "../support/minitest_helper"

private def with_file(text : String?, &)
  path = File.join(Dir.tempdir, "agesh-local-accounts-#{Random.rand(1_000_000_000)}")
  File.write(path, text) if text
  begin
    yield path
  ensure
    File.delete?(path)
  end
end

# Rewrites the file in one step: a temp file beside it, then rename over it,
# so a concurrent reader sees one whole generation, never a truncated file.
private def write_atomic(path : String, text : String)
  tmp = "#{path}.tmp-#{Random.rand(1_000_000_000)}"
  File.write(tmp, text)
  File.rename(tmp, path)
end

PASSWD_TEXT = <<-TEXT
  # a comment
  root:x:0:0:root:/root:/bin/bash

  +@netgroup
  -banned
  +::::::
  alice:x:1000:1001:Alice, Room 1:/home/alice:/bin/bash
  alice:x:2000:2000::/home/other:/bin/sh
  short:x:5:5
  noid:x:abc:5:::/bin/sh
  neggid:x:5:-1:::/bin/sh
  :x:6:6:::/bin/sh
  bob:x:1002:1002:::
  TEXT

describe AgeSh::Server::LocalAccounts::Passwd do
  it "knows the names in the file and nothing else" do
    with_file(PASSWD_TEXT) do |path|
      table = AgeSh::Server::LocalAccounts::Passwd.new(path)
      assert table.local?("root")
      assert table.local?("alice")
      assert table.local?("bob")
      refute table.local?("Alice")
      refute table.local?("alic")
      refute table.local?("")
      refute table.local?("netgroup")
      refute table.local?("banned")
      refute table.local?("short")
      refute table.local?("noid")
      refute table.local?("neggid")
    end
  end

  it "takes the first line for a name and compares uid and gid exactly" do
    with_file(PASSWD_TEXT) do |path|
      table = AgeSh::Server::LocalAccounts::Passwd.new(path)
      assert table.matches?("alice", 1000_u32)
      assert table.matches?("alice", 1000_u32, 1001_u32)
      refute table.matches?("alice", 2000_u32)
      refute table.matches?("alice", 1000_u32, 1000_u32)
      refute table.matches?("alice", 1001_u32)
      refute table.matches?("carol", 0_u32)
      assert table.matches?("root", 0_u32, 0_u32)
    end
  end

  it "picks up a change of the file and keeps the table while it is unchanged" do
    with_file("root:x:0:0:::\n") do |path|
      table = AgeSh::Server::LocalAccounts::Passwd.new(path)
      assert table.local?("root")
      refute table.local?("dave")

      # A file of another size is a change whatever its time says.
      File.write(path, "root:x:0:0:::\ndave:x:7:7:::\n")
      assert table.local?("dave")

      # Rewritten with the same size and a new inode (rename over it).
      other = path + ".new"
      File.write(other, "root:x:0:0:::\neve:x:8:8:::\n")
      File.rename(other, path)
      assert table.local?("eve")
      refute table.local?("dave")
    end
  end

  it "re-reads when only the modification time moved" do
    with_file("root:x:0:0:::\n") do |path|
      table = AgeSh::Server::LocalAccounts::Passwd.new(path)
      assert table.local?("root")
      File.write(path, "toor:x:0:0:::\n")
      File.touch(path, Time.utc + 3.seconds)
      assert table.local?("toor")
      refute table.local?("root")
    end
  end

  it "treats a missing, unreadable, oversized or irregular file as no accounts, without raising" do
    missing = AgeSh::Server::LocalAccounts::Passwd.new("/nonexistent/agesh-passwd")
    refute missing.local?("root")
    refute missing.matches?("root", 0_u32)

    with_file("x" * (AgeSh::Server::LocalAccounts::MAX_BYTES + 1)) do |path|
      refute AgeSh::Server::LocalAccounts::Passwd.new(path).local?("root")
    end

    # A directory is not a regular file.
    refute AgeSh::Server::LocalAccounts::Passwd.new(Dir.tempdir).local?("root")

    # A FIFO is not either, and opening it must not block.
    fifo = File.join(Dir.tempdir, "agesh-local-fifo-#{Random.rand(1_000_000)}")
    assert_equal 0, LibC.mkfifo(fifo, 0o600)
    begin
      refute AgeSh::Server::LocalAccounts::Passwd.new(fifo).local?("root")
    ensure
      File.delete?(fifo)
    end

    if LibC.geteuid != 0
      with_file("root:x:0:0:::\n") do |path|
        File.chmod(path, 0o000)
        refute AgeSh::Server::LocalAccounts::Passwd.new(path).local?("root")
      end
    end
  end

  it "recovers when the file appears later" do
    path = File.join(Dir.tempdir, "agesh-local-late-#{Random.rand(1_000_000)}")
    table = AgeSh::Server::LocalAccounts::Passwd.new(path)
    refute table.local?("root")
    File.write(path, "root:x:0:0:::\n")
    begin
      assert table.local?("root")
    ensure
      File.delete?(path)
    end
  end

  it "reads a symlink to the file, as some systems have /etc/passwd" do
    with_file("root:x:0:0:::\n") do |path|
      link = path + ".link"
      File.symlink(path, link)
      begin
        assert AgeSh::Server::LocalAccounts::Passwd.new(link).local?("root")
      ensure
        File.delete?(link)
      end
    end
  end
end

GROUP_TEXT = <<-TEXT
  # comment
  root:x:0:
  wheel:x:10:alice,bob
  docker:x:998:alice
  staff:x:50:alicia,alice2
  +@nis
  broken:x:abc:alice
  short:x:7
  dup:x:10:alice
  TEXT

describe AgeSh::Server::LocalAccounts::Groups do
  it "names the primary group and every group that lists the user exactly" do
    with_file(GROUP_TEXT) do |path|
      table = AgeSh::Server::LocalAccounts::Groups.new(path)
      assert_equal [1001_u32, 10_u32, 998_u32], table.groups_for("alice", 1001_u32)
      assert_equal [1002_u32, 10_u32], table.groups_for("bob", 1002_u32)
      # No prefix or substring matches, and an account in no group has its own.
      assert_equal [5_u32], table.groups_for("alic", 5_u32)
      assert_equal [0_u32], table.groups_for("root", 0_u32)
    end
  end

  it "does not repeat the primary group" do
    with_file(GROUP_TEXT) do |path|
      assert_equal [10_u32, 998_u32], AgeSh::Server::LocalAccounts::Groups.new(path).groups_for("alice", 10_u32)
    end
  end

  it "is nil when the file cannot be used" do
    assert_nil AgeSh::Server::LocalAccounts::Groups.new("/nonexistent/agesh-group").groups_for("alice", 1_u32)
    with_file("x" * (AgeSh::Server::LocalAccounts::MAX_BYTES + 1)) do |path|
      assert_nil AgeSh::Server::LocalAccounts::Groups.new(path).groups_for("alice", 1_u32)
    end
    assert_nil AgeSh::Server::LocalAccounts::Groups.new(Dir.tempdir).groups_for("alice", 1_u32)
  end

  it "is a list, not nil, for a file that is empty" do
    with_file("") do |path|
      assert_equal [3_u32], AgeSh::Server::LocalAccounts::Groups.new(path).groups_for("alice", 3_u32)
    end
  end

  it "follows a change of the file" do
    with_file("wheel:x:10:alice\n") do |path|
      table = AgeSh::Server::LocalAccounts::Groups.new(path)
      assert_equal [1_u32, 10_u32], table.groups_for("alice", 1_u32)
      File.write(path, "wheel:x:10:alice\nstaff:x:20:alice\n")
      assert_equal [1_u32, 10_u32, 20_u32], table.groups_for("alice", 1_u32)
    end
  end

  it "hands every concurrent reader a whole generation of the table" do
    with_file("wheel:x:10:alice\n") do |path|
      table = AgeSh::Server::LocalAccounts::Groups.new(path)
      # One generation lists alice in wheel only, the other in wheel and
      # staff. A reader must see one whole generation, never a mix and never
      # nil while the file is there.
      first = [1_u32, 10_u32]
      second = [1_u32, 10_u32, 99_u32]
      ok = Channel(Bool).new(1024)
      done = Channel(Nil).new
      4.times do
        spawn do
          200.times do
            ok.send([first, second].includes?(table.groups_for("alice", 1_u32)))
          end
          done.send(nil)
        end
      end
      100.times do
        write_atomic(path, "wheel:x:10:alice\nstaff:x:99:alice\n")
        Fiber.yield
        write_atomic(path, "wheel:x:10:alice\n")
        Fiber.yield
      end
      4.times { done.receive }
      ok.close
      bad = 0
      loop do
        verdict = ok.receive?
        break if verdict.nil?
        bad += 1 unless verdict
      end
      assert_equal 0, bad
    end
  end
end
