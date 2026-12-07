require "../support/minitest_helper"

# A valid age recipient for the given seed byte, encoded with the library the
# server parses keys with.
private def age_recipient(seed : UInt8) : String
  Age::Bech32.encode("age", Bytes.new(AgeSh::AuthorizedKeys::PUBLIC_KEY_BYTES, seed))
end

# The uid the spec's own files are owned by, standing in for the account the
# session would run as.
private def spec_uid : LibC::UidT
  LibC.getuid
end

# Runs the block with the path of a file holding `contents`, standing in for
# ~/.age/authorized_keys in a home directory it also creates. The modes are set
# explicitly because the umask would otherwise decide whether the file passes
# its own StrictModes check. Removes the tree afterwards.
private def with_authorized_keys(contents : String, &)
  home = File.join(Dir.tempdir, "agesh-authorized-keys-#{Random.rand(1_000_000)}")
  dir = File.join(home, ".age")
  Dir.mkdir(home, 0o700)
  Dir.mkdir(dir, 0o700)
  path = File.join(dir, "authorized_keys")
  File.write(path, contents)
  File.chmod(path, 0o600)
  begin
    yield path
  ensure
    File.delete(path)
    Dir.delete(dir)
    Dir.delete(home)
  end
end

describe AgeSh::AuthorizedKeys do
  it "authorizes a key written exactly as it was sent" do
    key = age_recipient(0_u8)
    with_authorized_keys("#{key}\n") do |path|
      assert AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
    end
  end

  it "authorizes the same key written in upper case" do
    key = age_recipient(0_u8)
    with_authorized_keys("#{key.upcase}\n") do |path|
      assert AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
    end
  end

  it "does not authorize a different key" do
    with_authorized_keys("#{age_recipient(1_u8)}\n") do |path|
      refute AgeSh::AuthorizedKeys.authorized?(path, age_recipient(0_u8), spec_uid)
    end
  end

  it "skips comments, blank lines and inline comments" do
    key = age_recipient(0_u8)
    contents = "# operator keys\n\n   \n#{key}   # laptop\n"
    with_authorized_keys(contents) do |path|
      assert AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
    end
  end

  it "returns false when the file does not exist" do
    path = File.join(Dir.tempdir, "agesh-authorized-keys-absent-#{Random.rand(1_000_000)}")
    refute AgeSh::AuthorizedKeys.authorized?(path, age_recipient(0_u8), spec_uid)
  end

  it "returns false instead of raising on a malformed key line" do
    contents = "not-a-key\nage1zzzz\nage1\n#\n"
    with_authorized_keys(contents) do |path|
      refute AgeSh::AuthorizedKeys.authorized?(path, age_recipient(0_u8), spec_uid)
    end
  end

  describe "StrictModes" do
    it "refuses a key file owned by another account than the one it is read for" do
      # The file belongs to this process, so the same file is authorized for its
      # own uid and refused for any other: ownership binds to the account the
      # session would run as, never to whoever owns the home directory.
      key = age_recipient(0_u8)
      with_authorized_keys("#{key}\n") do |path|
        assert AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
        refute AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid + 1)
        assert AgeSh::AuthorizedKeys.insecure_path_reason(path, spec_uid + 1)
      end
    end

    it "refuses a key file that the group can write" do
      key = age_recipient(0_u8)
      with_authorized_keys("#{key}\n") do |path|
        File.chmod(path, 0o620)
        refute AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
        assert AgeSh::AuthorizedKeys.insecure_path_reason(path, spec_uid)
      end
    end

    it "refuses a key file that everybody can write" do
      key = age_recipient(0_u8)
      with_authorized_keys("#{key}\n") do |path|
        File.chmod(path, 0o602)
        refute AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
      end
    end

    it "refuses a .age directory that the group can write" do
      key = age_recipient(0_u8)
      with_authorized_keys("#{key}\n") do |path|
        File.chmod(File.dirname(path), 0o770)
        refute AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
      end
    end

    it "refuses a home directory that everybody can write" do
      key = age_recipient(0_u8)
      with_authorized_keys("#{key}\n") do |path|
        File.chmod(File.dirname(File.dirname(path)), 0o777)
        refute AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
      end
    end

    it "accepts a sticky world-writable home directory, like /tmp" do
      key = age_recipient(0_u8)
      with_authorized_keys("#{key}\n") do |path|
        File.chmod(File.dirname(File.dirname(path)), 0o1777)
        assert AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
      end
    end

    it "says a key file that does not exist is not a permission problem" do
      path = File.join(Dir.tempdir, "agesh-authorized-keys-absent-#{Random.rand(1_000_000)}")
      assert_nil AgeSh::AuthorizedKeys.insecure_path_reason(path, spec_uid)
    end

    it "refuses a directory in place of the key file" do
      key = age_recipient(0_u8)
      home = File.join(Dir.tempdir, "agesh-authorized-keys-#{Random.rand(1_000_000)}")
      dir = File.join(home, ".age")
      path = File.join(dir, "authorized_keys")
      Dir.mkdir(home, 0o700)
      Dir.mkdir(dir, 0o700)
      Dir.mkdir(path, 0o700)

      begin
        refute AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
      ensure
        Dir.delete(path)
        Dir.delete(dir)
        Dir.delete(home)
      end
    end
  end
end
