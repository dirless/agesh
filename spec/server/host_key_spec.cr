require "file_utils"
require "../support/minitest_helper"

private def with_temp_dir(&block : String ->) : Nil
  dir = File.tempname("agesh-host-key-spec")
  Dir.mkdir_p(dir)
  begin
    block.call(dir)
  ensure
    FileUtils.rm_rf(dir)
  end
end

describe AgeSh::Server::HostKey do
  it "generates a host key on first use and reloads it unchanged" do
    with_temp_dir do |dir|
      path = File.join(dir, "host_key")

      generated = AgeSh::Server::HostKey.load_or_generate(path)
      assert File.exists?(path)
      # The secret must not be readable by anyone else from the moment it exists.
      assert_equal 0o600, File.info(path).permissions.value & 0o777
      assert_equal AgeSh::Constants::KEY_SIZE, generated.public_bytes.size
      assert_equal AgeSh::Constants::KEY_SIZE, generated.secret_bytes.size

      reloaded = AgeSh::Server::HostKey.load(path)
      assert_equal generated.public_key, reloaded.public_key
      assert_equal generated.public_bytes, reloaded.public_bytes
      assert_equal generated.secret_bytes, reloaded.secret_bytes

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
      assert_includes error.message.to_s, "no AGE secret key"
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

  it "tightens an existing host key when load_or_generate is called again" do
    with_temp_dir do |dir|
      path = File.join(dir, "host_key")
      AgeSh::Server::HostKey.load_or_generate(path)
      File.chmod(path, 0o640)

      AgeSh::Server::HostKey.load_or_generate(path)

      assert_equal 0o600, File.info(path).permissions.value & 0o777
    end
  end
end
