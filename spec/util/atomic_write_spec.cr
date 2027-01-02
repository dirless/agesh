require "../support/minitest_helper"

# A scratch directory per test, cleaned up even when a test leaves a stray
# temp file or subdirectory behind.
private def with_temp_dir(&)
  dir = File.join(Dir.tempdir, "agesh-atomic-write-#{Process.pid}-#{Random::Secure.hex(4)}")
  Dir.mkdir_p(dir, mode: 0o700)
  begin
    yield dir
  ensure
    Dir.children(dir).each do |name|
      path = File.join(dir, name)
      Dir.delete(path) rescue nil
      File.delete(path) rescue nil
    end
    Dir.delete(dir) rescue nil
  end
end

describe AgeSh::AtomicWrite do
  it "writes the content with the requested mode and leaves no temp file" do
    with_temp_dir do |dir|
      path = File.join(dir, "secret")
      AgeSh::AtomicWrite.write(path, "top secret\n", 0o600, ".agesh-test-")

      assert_equal "top secret\n", File.read(path)
      assert_equal 0o600, File.info(path).permissions.value & 0o777
      assert_equal ["secret"], Dir.children(dir)
    end
  end

  it "applies a looser mode to a public file" do
    with_temp_dir do |dir|
      path = File.join(dir, "public")
      AgeSh::AtomicWrite.write(path, "age1pub\n", 0o644, ".agesh-test-")

      assert_equal "age1pub\n", File.read(path)
      assert_equal 0o644, File.info(path).permissions.value & 0o777
      assert_equal ["public"], Dir.children(dir)
    end
  end

  it "replaces an existing file and leaves only the target behind" do
    with_temp_dir do |dir|
      path = File.join(dir, "target")
      File.write(path, "old\n")
      File.chmod(path, 0o600)

      AgeSh::AtomicWrite.write(path, "new\n", 0o600, ".agesh-test-")

      assert_equal "new\n", File.read(path)
      assert_equal 0o600, File.info(path).permissions.value & 0o777
      assert_equal ["target"], Dir.children(dir)
    end
  end

  it "writes an empty file" do
    with_temp_dir do |dir|
      path = File.join(dir, "empty")
      AgeSh::AtomicWrite.write(path, "", 0o600, ".agesh-test-")

      assert_equal "", File.read(path)
      assert_equal ["empty"], Dir.children(dir)
    end
  end
end
