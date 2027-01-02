require "file_utils"
require "../support/minitest_helper"

private def with_temp_dir(&block : String ->) : Nil
  dir = File.tempname("agesh-host-key-spec")
  Dir.mkdir_p(dir, mode: 0o700)
  begin
    block.call(dir)
  ensure
    FileUtils.rm_rf(dir)
  end
end

describe AgeSh::Server::HostKey do
  describe "check" do
    it "accepts a safe key and a missing key in a safe directory, and creates nothing" do
      with_temp_dir do |dir|
        path = File.join(dir, "host_key")
        AgeSh::Server::HostKey.check(path)
        assert_empty Dir.children(dir)

        File.write(path, "x\n")
        File.chmod(path, 0o600)
        AgeSh::Server::HostKey.check(path)
        File.chmod(path, 0o400)
        AgeSh::Server::HostKey.check(path)
        assert_equal ["host_key"], Dir.children(dir)
      end
    end

    it "refuses a key others can access, without changing it" do
      with_temp_dir do |dir|
        path = File.join(dir, "host_key")
        File.write(path, "x\n")
        File.chmod(path, 0o640)
        ex = assert_raises(AgeSh::Error) { AgeSh::Server::HostKey.check(path) }
        assert_includes ex.message.to_s, "chmod 600"
        assert_equal 0o640, File.info(path).permissions.value & 0o777
      end
    end

    it "refuses a link, a non-file, another owner and an unsafe directory" do
      with_temp_dir do |dir|
        target = File.join(dir, "target")
        File.write(target, "x\n")
        File.chmod(target, 0o600)
        link = File.join(dir, "link")
        File.symlink(target, link)
        assert_raises(AgeSh::Error) { AgeSh::Server::HostKey.check(link) }
        Dir.mkdir(File.join(dir, "adir"))
        assert_raises(AgeSh::Error) { AgeSh::Server::HostKey.check(File.join(dir, "adir")) }
        assert_raises(AgeSh::Error) { AgeSh::Server::HostKey.check(target, LibC.geteuid.to_i32 + 1) }

        File.chmod(dir, 0o777)
        assert_raises(AgeSh::Error) { AgeSh::Server::HostKey.check(target) }
        assert_raises(AgeSh::Error) { AgeSh::Server::HostKey.check(File.join(dir, "missing")) }
        File.chmod(dir, 0o700)
      end
    end

    it "refuses a missing directory" do
      with_temp_dir do |dir|
        ex = assert_raises(AgeSh::Error) { AgeSh::Server::HostKey.check(File.join(dir, "no", "host_key")) }
        assert_includes ex.message.to_s, "does not exist"
        refute File.exists?(File.join(dir, "no"))
      end
    end
  end

  it "generates a host key on first use and reloads it unchanged" do
    with_temp_dir do |dir|
      path = File.join(dir, "host_key")

      generated = AgeSh::Server::HostKey.load_or_generate(path)
      assert File.exists?(path)
      # The secret must not be readable by anyone else from the moment it exists.
      assert_equal 0o600, File.info(path).permissions.value & 0o777
      assert_equal AgeSh::Crypto::PQKey::PUBLIC_KEY_SIZE, generated.public_bytes.size
      assert_equal 1959, generated.public_key.size
      assert generated.public_key.starts_with?("age1pq1")
      assert_equal AgeSh::Crypto::PQKey.fingerprint(generated.public_bytes), generated.fingerprint
      assert File.read(path).starts_with?("AGE-SECRET-KEY-PQ-1")

      reloaded = AgeSh::Server::HostKey.load(path)
      assert_equal generated.public_key, reloaded.public_key
      assert_equal generated.public_bytes, reloaded.public_bytes
      assert_equal generated.fingerprint, reloaded.fingerprint
      # The cached private key is the one that matches the public half.
      assert_equal generated.public_bytes, reloaded.private_key.public_key

      # A stable key is what pinning relies on: a restart must not change it.
      assert_equal generated.public_key, AgeSh::Server::HostKey.load_or_generate(path).public_key
    end
  end

  it "does not regenerate a host key that already exists" do
    with_temp_dir do |dir|
      path = File.join(dir, "host_key")
      first = AgeSh::Server::HostKey.load_or_generate(path)
      contents = File.read(path)

      second = AgeSh::Server::HostKey.load_or_generate(path)
      assert_equal first.public_key, second.public_key
      assert_equal contents, File.read(path)
    end
  end

  it "refuses a missing host key file" do
    with_temp_dir do |dir|
      error = assert_raises(AgeSh::Error) do
        AgeSh::Server::HostKey.load(File.join(dir, "missing"))
      end
      assert_includes error.message.to_s, "not found"
    end
  end

  it "refuses a host key file without a secret key" do
    with_temp_dir do |dir|
      path = File.join(dir, "host_key")
      File.write(path, "# just a comment\n")
      error = assert_raises(AgeSh::Error) do
        AgeSh::Server::HostKey.load(path)
      end
      assert_includes error.message.to_s, "no AGE post-quantum secret key"
    end
  end

  it "refuses a classical host key file with a clear message" do
    with_temp_dir do |dir|
      path = File.join(dir, "host_key")
      File.write(path, "#{Age.keygen.secret_key.value}\n", perm: 0o600)

      error = assert_raises(AgeSh::Error) { AgeSh::Server::HostKey.load(path) }
      assert_includes error.message.to_s, "classical"
      assert_includes error.message.to_s, "no longer supported"
      assert_includes error.message.to_s, "Remove the file"
      # The server must not replace it behind the admin's back.
      assert_raises(AgeSh::Error) { AgeSh::Server::HostKey.load_or_generate(path) }
    end
  end

  it "does not let a classical line hide a post-quantum line" do
    with_temp_dir do |dir|
      path = File.join(dir, "host_key")
      secret, public = AgeSh::Crypto::PQKey.generate
      File.write(path, "#{Age.keygen.secret_key.value}\n#{secret}\n", perm: 0o600)

      assert_equal public, AgeSh::Server::HostKey.load(path).public_key
    end
  end

  it "loads an age-keygen style file with comment lines" do
    with_temp_dir do |dir|
      path = File.join(dir, "host_key")
      secret, public = AgeSh::Crypto::PQKey.generate
      File.write(path, "# created: 2026-01-01T00:00:00Z\n# public key: #{public}\n#{secret}\n", perm: 0o600)

      key = AgeSh::Server::HostKey.load(path)
      assert_equal public, key.public_key
      assert_equal public, AgeSh::Crypto::PQKey.public_key_string(key.private_key.public_key)
    end
  end

  it "ignores a commented-out classical key" do
    with_temp_dir do |dir|
      path = File.join(dir, "host_key")
      secret, public = AgeSh::Crypto::PQKey.generate
      File.write(path, "# #{Age.keygen.secret_key.value}\n#{secret}\n", perm: 0o600)

      assert_equal public, AgeSh::Server::HostKey.load(path).public_key
    end
  end

  it "refuses a corrupt post-quantum key without quoting it" do
    with_temp_dir do |dir|
      path = File.join(dir, "host_key")
      secret, _ = AgeSh::Crypto::PQKey.generate
      corrupt = secret[0...-1] + (secret[-1] == 'Q' ? "P" : "Q")
      File.write(path, "#{corrupt}\n", perm: 0o600)

      error = assert_raises(AgeSh::Error) { AgeSh::Server::HostKey.load(path) }
      assert_includes error.message.to_s, "invalid host key"
      refute_includes error.message.to_s, secret[18, 20]
    end
  end

  it "refuses a host key under the wrong HRP, of the wrong length or oversized" do
    with_temp_dir do |dir|
      path = File.join(dir, "host_key")
      lines = [
        Age::Bech32.encode("age-secret-key-pq-x", Random::Secure.random_bytes(32)).upcase,
        Age::Bech32.encode("age-secret-key-pq-", Random::Secure.random_bytes(31)).upcase,
        Age::Bech32.encode("age-secret-key-pq-", Random::Secure.random_bytes(33)).upcase,
        "AGE-SECRET-KEY-PQ-1#{"Q" * 3000}",
      ]
      lines.each do |line|
        File.write(path, "#{line}\n", perm: 0o600)
        error = assert_raises(AgeSh::Error) { AgeSh::Server::HostKey.load(path) }
        assert_includes error.message.to_s, "invalid host key"
      end
    end
  end

  # A host key readable by another local user can be copied and used to
  # impersonate the server, so an old 0644 key is tightened instead of used.
  it "tightens an existing host key readable by other users to 0600" do
    with_temp_dir do |dir|
      path = File.join(dir, "host_key")
      generated = AgeSh::Server::HostKey.load_or_generate(path)
      File.chmod(path, 0o644)

      reloaded = AgeSh::Server::HostKey.load(path)

      assert_equal 0o600, File.info(path).permissions.value & 0o777
      assert_equal generated.public_key, reloaded.public_key
    end
  end

  it "says so when a host key was readable by other users" do
    with_temp_dir do |dir|
      path = File.join(dir, "host_key")
      AgeSh::Server::HostKey.load_or_generate(path)
      File.chmod(path, 0o644)
      log = IO::Memory.new
      previous = AgeSh::Logger.io
      AgeSh::Logger.io = log
      begin
        AgeSh::Server::HostKey.load(path)
        assert_includes log.to_s, "was accessible to other users"
        log.clear
        AgeSh::Server::HostKey.load(path)
        assert_equal "", log.to_s
      ensure
        AgeSh::Logger.io = previous
      end
    end
  end

  it "tightens an existing host key when load_or_generate is called again" do
    with_temp_dir do |dir|
      path = File.join(dir, "host_key")
      AgeSh::Server::HostKey.load_or_generate(path)
      File.chmod(path, 0o640)

      AgeSh::Server::HostKey.load_or_generate(path)

      assert_equal 0o600, File.info(path).permissions.value & 0o777
    end
  end

  it "refuses a host key that is a symbolic link, without touching the target" do
    with_temp_dir do |dir|
      target = File.join(dir, "elsewhere")
      AgeSh::Server::HostKey.load_or_generate(target)
      File.chmod(target, 0o644)
      path = File.join(dir, "host_key")
      File.symlink(target, path)

      error = assert_raises(AgeSh::Error) { AgeSh::Server::HostKey.load_or_generate(path) }

      assert_includes error.message.to_s, "symbolic link"
      assert_equal 0o644, File.info(target).permissions.value & 0o777
    end
  end

  it "does not write a new key through a dangling symbolic link" do
    with_temp_dir do |dir|
      target = File.join(dir, "elsewhere")
      path = File.join(dir, "host_key")
      File.symlink(target, path)

      assert_raises(AgeSh::Error) { AgeSh::Server::HostKey.load_or_generate(path) }

      refute File.exists?(target)
    end
  end

  it "refuses a directory other users can write to" do
    with_temp_dir do |dir|
      existing = File.join(dir, "host_key")
      AgeSh::Server::HostKey.load_or_generate(existing)
      File.chmod(dir, 0o770)

      error = assert_raises(AgeSh::Error) { AgeSh::Server::HostKey.load(existing) }
      assert_includes error.message.to_s, "writable"
      assert_raises(AgeSh::Error) do
        AgeSh::Server::HostKey.load_or_generate(File.join(dir, "new_key"))
      end
      refute File.exists?(File.join(dir, "new_key"))
    end
  end

  it "refuses a directory other users can write to above the key directory" do
    with_temp_dir do |dir|
      inner = File.join(dir, "age")
      Dir.mkdir(inner, 0o700)
      path = File.join(inner, "host_key")
      AgeSh::Server::HostKey.load_or_generate(path)
      File.chmod(dir, 0o770)

      error = assert_raises(AgeSh::Error) { AgeSh::Server::HostKey.load(path) }
      assert_includes error.message.to_s, "writable"
    end
  end

  it "allows a sticky directory on the way up, as /tmp does" do
    with_temp_dir do |dir|
      sticky = File.join(dir, "sticky")
      Dir.mkdir(sticky, 0o700)
      File.chmod(sticky, 0o1777)
      inner = File.join(sticky, "age")
      Dir.mkdir(inner, 0o700)
      path = File.join(inner, "host_key")
      AgeSh::Server::HostKey.load_or_generate(path)
      AgeSh::Server::HostKey.load(path)
    end
  end

  it "refuses a symbolic link as the key directory" do
    with_temp_dir do |dir|
      real = File.join(dir, "real")
      Dir.mkdir(real, 0o700)
      link = File.join(dir, "link")
      File.symlink(real, link)

      assert_raises(AgeSh::Error) do
        AgeSh::Server::HostKey.load_or_generate(File.join(link, "host_key"))
      end
      refute File.exists?(File.join(real, "host_key"))
    end
  end

  it "refuses a host key that is not a regular file" do
    with_temp_dir do |dir|
      path = File.join(dir, "host_key")
      Dir.mkdir(path, 0o700)

      error = assert_raises(AgeSh::Error) { AgeSh::Server::HostKey.load(path) }
      assert_includes error.message.to_s, "not a regular file"
    end
  end

  it "refuses an oversized host key file" do
    with_temp_dir do |dir|
      path = File.join(dir, "host_key")
      AgeSh::Server::HostKey.load_or_generate(path)
      File.open(path, "a", &.print("# padding\n" * 1000))

      error = assert_raises(AgeSh::Error) { AgeSh::Server::HostKey.load(path) }
      assert_includes error.message.to_s, "larger than"
    end
  end

  # What a crash in the middle of a write leaves behind. Replacing it would
  # silently change the identity clients have pinned.
  it "refuses a partially written host key and leaves it in place" do
    with_temp_dir do |dir|
      ["", "AGE-SECRET-KEY-1QQQQ"].each_with_index do |partial, index|
        path = File.join(dir, "host_key_#{index}")
        File.write(path, partial, perm: 0o600)

        assert_raises(AgeSh::Error) { AgeSh::Server::HostKey.load_or_generate(path) }
        assert_equal partial, File.read(path)
      end
    end
  end

  it "leaves only the key file behind after generating one" do
    with_temp_dir do |dir|
      AgeSh::Server::HostKey.load_or_generate(File.join(dir, "host_key"))

      assert_equal ["host_key"], Dir.children(dir)
    end
  end

  it "reports a key directory it cannot create as an error" do
    with_temp_dir do |dir|
      blocker = File.join(dir, "file")
      File.write(blocker, "")

      assert_raises(AgeSh::Error) do
        AgeSh::Server::HostKey.load_or_generate(File.join(blocker, "sub", "host_key"))
      end
    end
  end

  it "refuses a host key owned by another account" do
    with_temp_dir do |dir|
      path = File.join(dir, "host_key")
      AgeSh::Server::HostKey.load_or_generate(path)
      foreign_uid = LibC.geteuid.to_i32 + 1

      error = assert_raises(AgeSh::Error) { AgeSh::Server::HostKey.load(path, foreign_uid) }
      assert_includes error.message.to_s, "owned by uid"
    end
  end

  # The loser of two concurrent first starts reaches `generate` with the
  # winner's key already in place.
  it "keeps a key that appeared before its own was published" do
    with_temp_dir do |dir|
      path = File.join(dir, "host_key")
      winner = AgeSh::Server::HostKey.generate(path)

      loser = AgeSh::Server::HostKey.generate(path)

      assert_equal winner.public_key, loser.public_key
      assert_equal ["host_key"], Dir.children(dir)
    end
  end
end
