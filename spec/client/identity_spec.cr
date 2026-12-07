require "../support/minitest_helper"

# A scratch directory per test. stdlib only: there is no fileutils shard.
private def with_temp_dir(&)
  dir = File.join(Dir.tempdir, "agesh-identity-#{Process.pid}-#{Random::Secure.hex(4)}")
  Dir.mkdir_p(dir, mode: 0o700)
  begin
    yield dir
  ensure
    Dir.children(dir).each { |name| File.delete(File.join(dir, name)) rescue nil }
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
      keypair = Age.keygen
      path = File.join(dir, "identity")
      write_identity(path, "#{keypair.secret_key.value}\n")

      identity = AgeSh::Client::Identity.load(path)

      assert_equal keypair.public_key.value, identity.public_key
      assert_equal 32, identity.secret_bytes.size
      assert_equal 32, identity.public_bytes.size
      assert_equal Age::X25519.public_from_private(identity.secret_bytes), identity.public_bytes
    end
  end

  it "accepts a lower-case key, since bech32 is case-insensitive" do
    with_temp_dir do |dir|
      keypair = Age.keygen
      path = File.join(dir, "identity")
      write_identity(path, "#{keypair.secret_key.value.downcase}\n")

      identity = AgeSh::Client::Identity.load(path)

      assert_equal keypair.public_key.value, identity.public_key
    end
  end

  it "ignores comments, blank lines and surrounding whitespace" do
    with_temp_dir do |dir|
      keypair = Age.keygen
      path = File.join(dir, "identity")
      write_identity(path, "# created by agesh keygen\n\n  #{keypair.secret_key.value}  \n")

      assert_equal keypair.public_key.value, AgeSh::Client::Identity.load(path).public_key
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
      write_identity(path, "# only a comment\nage1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p\n")

      ex = assert_raises(AgeSh::Error) { AgeSh::Client::Identity.load(path) }
      assert_includes ex.message.to_s, "no AGE secret key"
    end
  end

  it "raises on a key whose bech32 checksum does not hold" do
    with_temp_dir do |dir|
      path = File.join(dir, "identity")
      write_identity(path, "#{corrupt_checksum(Age.keygen.secret_key.value)}\n")

      ex = assert_raises(AgeSh::Error) { AgeSh::Client::Identity.load(path) }
      assert_includes ex.message.to_s, "invalid secret key"
    end
  end

  it "raises on a key encoded under the wrong HRP" do
    with_temp_dir do |dir|
      path = File.join(dir, "identity")
      # A bech32 string whose text still starts with AGE-SECRET-KEY-1 but whose
      # decoded HRP is "age-secret-key-1", so only the HRP check can reject it.
      wrong = Age::Bech32.encode("age-secret-key-1", Random::Secure.random_bytes(32)).upcase
      write_identity(path, "#{wrong}\n")

      ex = assert_raises(AgeSh::Error) { AgeSh::Client::Identity.load(path) }
      assert_includes ex.message.to_s, "unexpected key type"
    end
  end

  it "raises when the key decodes to the wrong length" do
    with_temp_dir do |dir|
      path = File.join(dir, "identity")
      short = Age::Bech32.encode("age-secret-key-", Random::Secure.random_bytes(16)).upcase
      write_identity(path, "#{short}\n")

      ex = assert_raises(AgeSh::Error) { AgeSh::Client::Identity.load(path) }
      assert_includes ex.message.to_s, "expected 32"
    end
  end

  # ssh and age warn about a readable key rather than refusing it, and the
  # warning has to name the file and the fix, or it is just noise.
  describe ".permissions_warning" do
    it "stays silent for a 0600 file in a 0700 directory" do
      with_temp_dir do |dir|
        path = File.join(dir, "identity")
        write_identity(path, "#{Age.keygen.secret_key.value}\n")

        assert_nil AgeSh::Client::Identity.permissions_warning(path)
      end
    end

    it "warns about every group and world permission bit on the file" do
      with_temp_dir do |dir|
        path = File.join(dir, "identity")
        write_identity(path, "#{Age.keygen.secret_key.value}\n")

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
        write_identity(path, "#{Age.keygen.secret_key.value}\n")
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
        write_identity(path, "#{Age.keygen.secret_key.value}\n")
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
      keypair = Age.keygen
      path = File.join(dir, "identity")
      write_identity(path, "#{keypair.secret_key.value}\n")
      File.chmod(path, 0o644)

      output, error = capture_io do
        assert_equal keypair.public_key.value, AgeSh::Client::Identity.load(path).public_key
      end

      # Progress dots from earlier tests can land in the captured stdout, so
      # only the absence of the warning there is asserted.
      refute_includes output, "Warning:"
      assert_includes error, "Warning:"
      assert_includes error, "chmod 600 #{path}"
    end
  end

  it "prints nothing at all for a private identity file" do
    with_temp_dir do |dir|
      path = File.join(dir, "identity")
      write_identity(path, "#{Age.keygen.secret_key.value}\n")

      _, error = capture_io { AgeSh::Client::Identity.load(path) }

      assert_equal "", error
    end
  end
end
