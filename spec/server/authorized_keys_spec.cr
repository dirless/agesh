require "../support/minitest_helper"

# A valid age recipient for the given seed byte, encoded with the library the
# server parses keys with.
private def age_recipient(seed : UInt8) : String
  Age::Bech32.encode("age", Bytes.new(AgeSh::AuthorizedKeys::PUBLIC_KEY_BYTES, seed))
end

# Runs the block with the path of a file holding `contents`, in the system temp
# directory. Removes the file afterwards.
private def with_authorized_keys(contents : String, &)
  dir = File.join(Dir.tempdir, "agesh-authorized-keys-#{Random.rand(1_000_000)}")
  Dir.mkdir(dir)
  path = File.join(dir, "authorized_keys")
  File.write(path, contents)
  begin
    yield path
  ensure
    File.delete(path)
    Dir.delete(dir)
  end
end

describe AgeSh::AuthorizedKeys do
  it "authorizes a key written exactly as it was sent" do
    key = age_recipient(0_u8)
    with_authorized_keys("#{key}\n") do |path|
      assert AgeSh::AuthorizedKeys.authorized?(path, key)
    end
  end

  it "authorizes the same key written in upper case" do
    key = age_recipient(0_u8)
    with_authorized_keys("#{key.upcase}\n") do |path|
      assert AgeSh::AuthorizedKeys.authorized?(path, key)
    end
  end

  it "does not authorize a different key" do
    with_authorized_keys("#{age_recipient(1_u8)}\n") do |path|
      refute AgeSh::AuthorizedKeys.authorized?(path, age_recipient(0_u8))
    end
  end

  it "skips comments, blank lines and inline comments" do
    key = age_recipient(0_u8)
    contents = "# operator keys\n\n   \n#{key}   # laptop\n"
    with_authorized_keys(contents) do |path|
      assert AgeSh::AuthorizedKeys.authorized?(path, key)
    end
  end

  it "returns false when the file does not exist" do
    path = File.join(Dir.tempdir, "agesh-authorized-keys-absent-#{Random.rand(1_000_000)}")
    refute AgeSh::AuthorizedKeys.authorized?(path, age_recipient(0_u8))
  end

  it "returns false instead of raising on a malformed key line" do
    contents = "not-a-key\nage1zzzz\nage1\n#\n"
    with_authorized_keys(contents) do |path|
      refute AgeSh::AuthorizedKeys.authorized?(path, age_recipient(0_u8))
    end
  end
end
