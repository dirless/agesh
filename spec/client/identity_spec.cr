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

describe AgeSh::Client::Identity do
  it "loads a generated key and derives its public key" do
    with_temp_dir do |dir|
      keypair = Age.keygen
      path = File.join(dir, "identity")
      File.write(path, "#{keypair.secret_key.value}\n")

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
      File.write(path, "#{keypair.secret_key.value.downcase}\n")

      identity = AgeSh::Client::Identity.load(path)

      assert_equal keypair.public_key.value, identity.public_key
    end
  end

  it "ignores comments, blank lines and surrounding whitespace" do
    with_temp_dir do |dir|
      keypair = Age.keygen
      path = File.join(dir, "identity")
      File.write(path, "# created by agesh keygen\n\n  #{keypair.secret_key.value}  \n")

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
      File.write(path, "# only a comment\nage1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p\n")

      ex = assert_raises(AgeSh::Error) { AgeSh::Client::Identity.load(path) }
      assert_includes ex.message.to_s, "no AGE secret key"
    end
  end

  it "raises on a key whose bech32 checksum does not hold" do
    with_temp_dir do |dir|
      path = File.join(dir, "identity")
      File.write(path, "#{corrupt_checksum(Age.keygen.secret_key.value)}\n")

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
      File.write(path, "#{wrong}\n")

      ex = assert_raises(AgeSh::Error) { AgeSh::Client::Identity.load(path) }
      assert_includes ex.message.to_s, "unexpected key type"
    end
  end

  it "raises when the key decodes to the wrong length" do
    with_temp_dir do |dir|
      path = File.join(dir, "identity")
      short = Age::Bech32.encode("age-secret-key-", Random::Secure.random_bytes(16)).upcase
      File.write(path, "#{short}\n")

      ex = assert_raises(AgeSh::Error) { AgeSh::Client::Identity.load(path) }
      assert_includes ex.message.to_s, "expected 32"
    end
  end
end
