require "../support/minitest_helper"

# A scratch directory per test. stdlib only: there is no fileutils shard.
private def with_temp_dir(&)
  dir = File.join(Dir.tempdir, "agesh-identity-#{Process.pid}-#{Random::Secure.hex(4)}")
  Dir.mkdir_p(dir, mode: 0o700)
  begin
    yield dir
  ensure
    Dir.children(dir).each do |name|
      path = File.join(dir, name)
      # A test that left a subdirectory or a link gets the same cleanup.
      Dir.delete(path) rescue nil
      File.delete(path) rescue nil
    end
    Dir.delete(dir) rescue nil
  end
end

# Turns the last checksum character into a different one, which always breaks
# the bech32 checksum without touching the HRP.
private def corrupt_checksum(secret : String) : String
  last = secret[-1]
  secret[0...-1] + (last == 'Q' ? "P" : "Q")
end

# Writes an identity file the way `keygen` does, 0600, so the permission check
# stays quiet for the cases that are about the key format.
private def write_identity(path : String, contents : String) : Nil
  File.write(path, contents)
  File.chmod(path, 0o600)
end

describe AgeSh::Client::Identity do
  it "loads a generated key and derives its public key" do
    with_temp_dir do |dir|
      secret, public = AgeSh::Crypto::PQKey.generate
      path = File.join(dir, "identity")
      write_identity(path, "#{secret}\n")

      identity = AgeSh::Client::Identity.load(path)

      assert_equal public, identity.public_key
      assert_equal 1216, identity.public_bytes.size
      assert_equal AgeSh::Crypto::PQKey.parse_public(public), identity.public_bytes
      assert_equal AgeSh::Crypto::PQKey.fingerprint(identity.public_bytes), identity.fingerprint
      assert_equal identity.public_bytes, identity.private_key.public_key
    end
  end

  it "accepts a lower-case key, since bech32 is case-insensitive" do
    with_temp_dir do |dir|
      secret, public = AgeSh::Crypto::PQKey.generate
      path = File.join(dir, "identity")
      write_identity(path, "#{secret.downcase}\n")

      assert_equal public, AgeSh::Client::Identity.load(path).public_key
    end
  end

  it "ignores comments, blank lines and surrounding whitespace" do
    with_temp_dir do |dir|
      secret, public = AgeSh::Crypto::PQKey.generate
      path = File.join(dir, "identity")
      write_identity(path, "# created by agesh keygen\n\n  #{secret}  \n")

      assert_equal public, AgeSh::Client::Identity.load(path).public_key
    end
  end

  it "loads a file in age-keygen's layout" do
    with_temp_dir do |dir|
      secret, public = AgeSh::Crypto::PQKey.generate
      path = File.join(dir, "identity")
      contents = AgeSh::Client::Identity.file_contents(secret, public, Time.utc(2026, 1, 2, 3, 4, 5))
      assert_equal "# created: 2026-01-02T03:04:05Z\n# public key: #{public}\n#{secret}\n", contents
      write_identity(path, contents)

      assert_equal public, AgeSh::Client::Identity.load(path).public_key
    end
  end

  it "writes a file that load reads back" do
    with_temp_dir do |dir|
      secret, public = AgeSh::Crypto::PQKey.generate
      path = File.join(dir, "identity")
      AgeSh::Client::Identity.write_secret(path, AgeSh::Client::Identity.file_contents(secret, public))

      assert_equal 0o600, File.info(path).permissions.value & 0o777
      assert_equal public, AgeSh::Client::Identity.load(path).public_key
    end
  end

  it "raises a clean error when the file does not exist" do
    with_temp_dir do |dir|
      path = File.join(dir, "missing")
      ex = assert_raises(AgeSh::Error) { AgeSh::Client::Identity.load(path) }
      assert_includes ex.message.to_s, "not found"
      assert_includes ex.message.to_s, path
    end
  end

  it "raises when the file has no secret key line" do
    with_temp_dir do |dir|
      path = File.join(dir, "identity")
      write_identity(path, "# only a comment\n#{AgeSh::Crypto::PQKey.generate[1]}\n")

      ex = assert_raises(AgeSh::Error) { AgeSh::Client::Identity.load(path) }
      assert_includes ex.message.to_s, "no AGE post-quantum secret key"
    end
  end

  it "refuses a classical-only identity file with advice to run keygen" do
    with_temp_dir do |dir|
      path = File.join(dir, "identity")
      write_identity(path, "# created\n#{Age.keygen.secret_key.value}\n")

      ex = assert_raises(AgeSh::Error) { AgeSh::Client::Identity.load(path) }
      message = ex.message.to_s
      assert_includes message, "classical"
      assert_includes message, "no longer supported"
      assert_includes message, "agesh keygen -f"
      assert_includes message, "authorized_keys"
    end
  end

  it "does not let a classical line hide a post-quantum line" do
    with_temp_dir do |dir|
      secret, public = AgeSh::Crypto::PQKey.generate
      path = File.join(dir, "identity")
      write_identity(path, "#{Age.keygen.secret_key.value}\n#{secret}\n")

      assert_equal public, AgeSh::Client::Identity.load(path).public_key
    end
  end

  it "ignores a commented-out classical key" do
    with_temp_dir do |dir|
      secret, public = AgeSh::Crypto::PQKey.generate
      path = File.join(dir, "identity")
      write_identity(path, "# #{Age.keygen.secret_key.value}\n#{secret}\n")

      assert_equal public, AgeSh::Client::Identity.load(path).public_key
    end
  end

  it "raises on a key whose bech32 checksum does not hold" do
    with_temp_dir do |dir|
      path = File.join(dir, "identity")
      write_identity(path, "#{corrupt_checksum(AgeSh::Crypto::PQKey.generate[0])}\n")

      ex = assert_raises(AgeSh::Error) { AgeSh::Client::Identity.load(path) }
      assert_includes ex.message.to_s, "invalid secret key"
    end
  end

  it "raises on a key encoded under the wrong HRP" do
    with_temp_dir do |dir|
      path = File.join(dir, "identity")
      # Text that starts with AGE-SECRET-KEY-PQ- but decodes under another HRP.
      wrong = Age::Bech32.encode("age-secret-key-pq-x", Random::Secure.random_bytes(32)).upcase
      write_identity(path, "#{wrong}\n")

      ex = assert_raises(AgeSh::Error) { AgeSh::Client::Identity.load(path) }
      assert_includes ex.message.to_s, "invalid secret key"
    end
  end

  it "raises when the key decodes to the wrong length" do
    with_temp_dir do |dir|
      path = File.join(dir, "identity")
      short = Age::Bech32.encode("age-secret-key-pq-", Random::Secure.random_bytes(16)).upcase
      write_identity(path, "#{short}\n")

      ex = assert_raises(AgeSh::Error) { AgeSh::Client::Identity.load(path) }
      assert_includes ex.message.to_s, "invalid secret key"
    end
  end

  it "raises when the key is one byte off the exact length" do
    with_temp_dir do |dir|
      path = File.join(dir, "identity")
      [31, 33].each do |size|
        wrong = Age::Bech32.encode("age-secret-key-pq-", Random::Secure.random_bytes(size)).upcase
        write_identity(path, "#{wrong}\n")

        ex = assert_raises(AgeSh::Error) { AgeSh::Client::Identity.load(path) }
        assert_includes ex.message.to_s, "invalid secret key"
      end
    end
  end

  it "refuses an oversized secret key line" do
    with_temp_dir do |dir|
      path = File.join(dir, "identity")
      write_identity(path, "AGE-SECRET-KEY-PQ-1#{"Q" * 3000}\n")

      ex = assert_raises(AgeSh::Error) { AgeSh::Client::Identity.load(path) }
      assert_includes ex.message.to_s, "invalid secret key"
    end
  end

  it "refuses an oversized identity file" do
    with_temp_dir do |dir|
      path = File.join(dir, "identity")
      write_identity(path, "# #{"x" * 5000}\n#{AgeSh::Crypto::PQKey.generate[0]}\n")

      ex = assert_raises(AgeSh::Error) { AgeSh::Client::Identity.load(path) }
      assert_includes ex.message.to_s, "larger than"
    end
  end

  # ssh and age warn about a readable key rather than refusing it, and the
  # warning has to name the file and the fix, or it is just noise.
  describe ".permissions_warning" do
    it "stays silent for a 0600 file in a 0700 directory" do
      with_temp_dir do |dir|
        path = File.join(dir, "identity")
        write_identity(path, "#{AgeSh::Crypto::PQKey.generate[0]}\n")

        assert_nil AgeSh::Client::Identity.permissions_warning(path)
      end
    end

    it "warns about every group and world permission bit on the file" do
      with_temp_dir do |dir|
        path = File.join(dir, "identity")
        write_identity(path, "#{AgeSh::Crypto::PQKey.generate[0]}\n")

        [0o640, 0o604, 0o660, 0o644, 0o777].each do |mode|
          File.chmod(path, mode)
          warning = AgeSh::Client::Identity.permissions_warning(path)
          refute_nil warning
          assert_includes warning.to_s, path
          assert_includes warning.to_s, "chmod 600 #{path}"
          assert_includes warning.to_s, mode.to_s(8)
        end
      end
    end

    it "warns when the parent directory is group or world writable" do
      with_temp_dir do |dir|
        path = File.join(dir, "identity")
        write_identity(path, "#{AgeSh::Crypto::PQKey.generate[0]}\n")
        File.chmod(dir, 0o770)

        warning = AgeSh::Client::Identity.permissions_warning(path)
        refute_nil warning
        assert_includes warning.to_s, dir
        assert_includes warning.to_s, "chmod 700 #{dir}"
        # A public directory alone must not be reported as a readable key.
        refute_includes warning.to_s, "chmod 600"
      end
    end

    it "warns about both when the file and its directory are exposed" do
      with_temp_dir do |dir|
        path = File.join(dir, "identity")
        write_identity(path, "#{AgeSh::Crypto::PQKey.generate[0]}\n")
        File.chmod(path, 0o644)
        File.chmod(dir, 0o775)

        warning = AgeSh::Client::Identity.permissions_warning(path).to_s
        assert_includes warning, "chmod 600 #{path}"
        assert_includes warning, "chmod 700 #{dir}"
        refute_includes warning, "\n", "one line only"
      end
    end
  end

  it "still loads an exposed identity file instead of locking the user out" do
    with_temp_dir do |dir|
      secret, public = AgeSh::Crypto::PQKey.generate
      path = File.join(dir, "identity")
      write_identity(path, "#{secret}\n")
      File.chmod(path, 0o644)

      output, error = capture_io do
        assert_equal public, AgeSh::Client::Identity.load(path).public_key
      end

      # Progress dots from earlier tests can land in the captured stdout, so
      # only the absence of the warning there is asserted.
      refute_includes output, "Warning:"
      assert_includes error, "Warning:"
      assert_includes error, "chmod 600 #{path}"
    end
  end

  # A local attacker who can write the identity directory can plant a FIFO or a
  # link at the identity path. The load must refuse both without blocking, and
  # must never touch the target of a link.
  it "refuses an identity file that is a symlink and leaves its target alone" do
    with_temp_dir do |dir|
      secret = AgeSh::Crypto::PQKey.generate[0]
      target = File.join(dir, "target")
      write_identity(target, "#{secret}\n")
      # Exposed on purpose: tightening through the link would chmod this file.
      File.chmod(target, 0o644)
      path = File.join(dir, "identity")
      File.symlink(target, path)

      error = assert_raises(AgeSh::Error) { AgeSh::Client::Identity.load(path) }
      assert_includes error.message.to_s, "symbolic link"
      assert_includes error.message.to_s, path
      assert_equal 0o644, File.info(target).permissions.value & 0o777
      assert_equal "#{secret}\n", File.read(target)
    end
  end

  it "refuses an identity inside a group or world writable directory" do
    with_temp_dir do |dir|
      path = File.join(dir, "identity")
      write_identity(path, "#{AgeSh::Crypto::PQKey.generate[0]}\n")
      File.chmod(dir, 0o777)

      error = assert_raises(AgeSh::Error) { AgeSh::Client::Identity.load(path) }
      assert_includes error.message.to_s, "writable"
    end
  end

  # An ancestor of the identity directory can swap that directory — and the
  # identity inside it — behind the checks on the directory itself, so the
  # whole chain up to the root is checked, as in `Server::HostKey`.
  it "refuses an identity in a group or world writable directory above the identity directory" do
    with_temp_dir do |dir|
      inner = File.join(dir, "keys")
      Dir.mkdir(inner, 0o700)
      path = File.join(inner, "identity")
      begin
        write_identity(path, "#{AgeSh::Crypto::PQKey.generate[0]}\n")
        File.chmod(dir, 0o777)

        error = assert_raises(AgeSh::Error) { AgeSh::Client::Identity.load(path) }
        assert_includes error.message.to_s, "writable"
      ensure
        File.chmod(dir, 0o700)
        File.delete(path) if File.exists?(path)
        Dir.delete(inner)
      end
    end
  end

  # A sticky directory on the way up (like /tmp) stops another user renaming or
  # replacing the entry, so it is allowed even when it is world writable.
  it "allows a sticky directory on the way up, as /tmp does" do
    with_temp_dir do |dir|
      sticky = File.join(dir, "sticky")
      Dir.mkdir(sticky, 0o700)
      File.chmod(sticky, 0o1777)
      inner = File.join(sticky, "keys")
      Dir.mkdir(inner, 0o700)
      path = File.join(inner, "identity")
      begin
        write_identity(path, "#{AgeSh::Crypto::PQKey.generate[0]}\n")

        AgeSh::Client::Identity.load(path)
      ensure
        File.chmod(sticky, 0o700)
        File.delete(path) if File.exists?(path)
        Dir.delete(inner)
        Dir.delete(sticky)
      end
    end
  end

  it "refuses a FIFO at the identity path without waiting for a writer" do
    with_temp_dir do |dir|
      path = File.join(dir, "identity")
      assert_equal 0, LibC.mkfifo(path, 0o600)

      error = assert_raises(AgeSh::Error) { AgeSh::Client::Identity.load(path) }
      assert_includes error.message.to_s, "not a regular file"
    end
  end

  it "prints nothing at all for a private identity file" do
    with_temp_dir do |dir|
      path = File.join(dir, "identity")
      write_identity(path, "#{AgeSh::Crypto::PQKey.generate[0]}\n")

      _, error = capture_io { AgeSh::Client::Identity.load(path) }

      assert_equal "", error
    end
  end

  it "tightens an exposed identity file after warning about it" do
    with_temp_dir do |dir|
      secret, public = AgeSh::Crypto::PQKey.generate
      path = File.join(dir, "identity")
      write_identity(path, "#{secret}\n")
      File.chmod(path, 0o644)

      _, error = capture_io do
        assert_equal public, AgeSh::Client::Identity.load(path).public_key
      end

      # The warning is advice; loading must also make it true.
      assert_includes error, "Warning:"
      assert_equal 0o600, File.info(path).permissions.value & 0o777
    end
  end

  describe ".prepare_directory" do
    it "creates a missing key directory 0700" do
      with_temp_dir do |dir|
        path = File.join(dir, "keys")
        AgeSh::Client::Identity.prepare_directory(path)

        assert_equal 0o700, File.info(path).permissions.value & 0o777
      end
    end

    it "refuses a key directory writable by other users" do
      with_temp_dir do |dir|
        File.chmod(dir, 0o777)

        error = assert_raises(AgeSh::Error) { AgeSh::Client::Identity.prepare_directory(dir) }
        assert_includes error.message.to_s, "writable"
      end
    end

    it "refuses a key directory with a group or world writable directory above it" do
      with_temp_dir do |dir|
        inner = File.join(dir, "keys")
        begin
          File.chmod(dir, 0o777)

          error = assert_raises(AgeSh::Error) { AgeSh::Client::Identity.prepare_directory(inner) }
          assert_includes error.message.to_s, "writable"
        ensure
          File.chmod(dir, 0o700)
          Dir.delete(inner) if Dir.exists?(inner)
        end
      end
    end

    it "refuses a key directory reached through a symlink" do
      with_temp_dir do |dir|
        real = File.join(dir, "real")
        Dir.mkdir(real, 0o700)
        link = File.join(dir, "link")
        File.symlink(real, link)

        error = assert_raises(AgeSh::Error) { AgeSh::Client::Identity.prepare_directory(link) }
        assert_includes error.message.to_s, "symbolic link"
      end
    end
  end

  # Key generation must never follow a link someone else planted in ~/.age:
  # the write would land on whichever file the link points at.
  describe ".write_secret" do
    it "writes a new identity readable only by its owner" do
      with_temp_dir do |dir|
        path = File.join(dir, "identity")
        AgeSh::Client::Identity.write_secret(path, "AGE-SECRET-KEY-TEST")

        assert_equal "AGE-SECRET-KEY-TEST\n", File.read(path)
        assert_equal 0o600, File.info(path).permissions.value & 0o777
      end
    end

    it "refuses to write through a symlink and leaves its target alone" do
      with_temp_dir do |dir|
        target = File.join(dir, "target")
        File.write(target, "untouched\n")
        path = File.join(dir, "identity")
        File.symlink(target, path)

        error = assert_raises(AgeSh::Error) do
          AgeSh::Client::Identity.write_secret(path, "AGE-SECRET-KEY-TEST")
        end
        assert_includes error.message.to_s, "symbolic link"
        assert_equal "untouched\n", File.read(target)
      end
    end

    it "replaces an existing regular identity, leaving no temporary file" do
      with_temp_dir do |dir|
        path = File.join(dir, "identity")
        File.write(path, "old\n")

        AgeSh::Client::Identity.write_secret(path, "AGE-SECRET-KEY-NEW")

        assert_equal "AGE-SECRET-KEY-NEW\n", File.read(path)
        assert_equal ["identity"], Dir.children(dir)
      end
    end
  end

  describe ".write_public" do
    it "writes a new public key" do
      with_temp_dir do |dir|
        path = File.join(dir, "identity.pub")
        AgeSh::Client::Identity.write_public(path, "age1pub", force: false)

        assert_equal "age1pub\n", File.read(path)
      end
    end

    it "refuses to overwrite an existing file without force" do
      with_temp_dir do |dir|
        path = File.join(dir, "identity.pub")
        File.write(path, "age1old\n")

        error = assert_raises(AgeSh::Error) do
          AgeSh::Client::Identity.write_public(path, "age1new", force: false)
        end
        assert_includes error.message.to_s, "already exists"
        assert_equal "age1old\n", File.read(path)
      end
    end

    it "replaces an existing regular file with force" do
      with_temp_dir do |dir|
        path = File.join(dir, "identity.pub")
        File.write(path, "age1old\n")

        AgeSh::Client::Identity.write_public(path, "age1new", force: true)

        assert_equal "age1new\n", File.read(path)
      end
    end

    it "refuses a symlink even with force" do
      with_temp_dir do |dir|
        target = File.join(dir, "target")
        File.write(target, "untouched\n")
        path = File.join(dir, "identity.pub")
        File.symlink(target, path)

        error = assert_raises(AgeSh::Error) do
          AgeSh::Client::Identity.write_public(path, "age1new", force: true)
        end
        assert_includes error.message.to_s, "symbolic link"
        assert_equal "untouched\n", File.read(target)
      end
    end
  end
end
