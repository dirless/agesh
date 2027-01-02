require "../support/copy_helpers"
require "../../src/cli/copy.cr"

# The far end of the copies below is this spec binary: the age-cp server mode
# is compiled into it, so the copies reach the real server code over a real
# agesh session without a second build. It has to be checked before anything
# else runs, because the spec binary would otherwise run its tests here.
if AgeSh::CopyCLI.server_mode?(ARGV)
  AgeSh::CopyServer.serve(ARGV[1..])
end

describe "age-cp direct copies over a real session" do
  it "pushes a tree and pulls it back unchanged" do
    skip copy_spec_far_end_skip_reason.to_s if copy_spec_far_end_skip_reason
    with_copy_server do |port, client|
      user = copy_spec_username
      src = File.tempname("agesh-copy-src")
      back = File.tempname("agesh-copy-back")
      remote = File.tempname("agesh-copy-remote")
      begin
        copy_spec_make_tree(src)
        # No switches: a plain copy must take a whole tree.
        options = copy_spec_options(user, port)

        push = AgeSh::CopyCLI::DirectPlan.new(true, "127.0.0.1", port, user, "#{src}/", remote)
        assert_equal 0, AgeSh::CopyCLI.run_direct_copy(options, push, client.next)
        assert_equal copy_spec_snapshot(src), copy_spec_snapshot(remote)

        pull = AgeSh::CopyCLI::DirectPlan.new(false, "127.0.0.1", port, user, back, "#{remote}/")
        Dir.mkdir_p(back)
        assert_equal 0, AgeSh::CopyCLI.run_direct_copy(options, pull, client.next)
        assert_equal copy_spec_snapshot(src), copy_spec_snapshot(back)
      ensure
        FileUtils.rm_rf(src) rescue nil
        FileUtils.rm_rf(back) rescue nil
        FileUtils.rm_rf(remote) rescue nil
      end
    end
  end

  it "pulls a single file that is several megabytes long" do
    skip copy_spec_far_end_skip_reason.to_s if copy_spec_far_end_skip_reason
    with_copy_server do |port, client|
      user = copy_spec_username
      dir = File.tempname("agesh-copy-one")
      Dir.mkdir_p(dir)
      begin
        content = Random::Secure.random_bytes(5 * 1024 * 1024 + 3)
        source = File.join(dir, "source.bin")
        File.write(source, content)
        dest = File.join(dir, "copy.bin")
        plan = AgeSh::CopyCLI::DirectPlan.new(false, "127.0.0.1", port, user, dest, source)
        assert_equal 0, AgeSh::CopyCLI.run_direct_copy(copy_spec_options(user, port), plan, client.next)
        assert_equal content, File.read(dest).to_slice
      ensure
        FileUtils.rm_rf(dir) rescue nil
      end
    end
  end

  it "pushes a small file over a much larger one already at the destination" do
    skip copy_spec_far_end_skip_reason.to_s if copy_spec_far_end_skip_reason
    with_copy_server do |port, client|
      user = copy_spec_username
      dir = File.tempname("agesh-copy-shrink")
      src = File.join(dir, "src")
      remote = File.join(dir, "remote")
      begin
        Dir.mkdir_p(src)
        Dir.mkdir_p(remote)
        # The block list describes the copy at the destination, which is
        # routinely far larger than the file replacing it -- a rotation, a
        # config shrunk -- and the sender must not refuse the list for that
        # (issue 84); stock rsync completes the same transfer.
        File.write(File.join(remote, "file.bin"), Random::Secure.random_bytes(2 * 1024 * 1024))
        small = Random::Secure.random_bytes(8 * 1024)
        File.write(File.join(src, "file.bin"), small)

        plan = AgeSh::CopyCLI::DirectPlan.new(true, "127.0.0.1", port, user, "#{src}/", "#{remote}/")
        assert_equal 0, AgeSh::CopyCLI.run_direct_copy(copy_spec_options(user, port), plan, client.next)
        assert_equal small, File.read(File.join(remote, "file.bin")).to_slice
      ensure
        FileUtils.rm_rf(dir) rescue nil
      end
    end
  end

  it "leaves device nodes and fifos out unless -D is given" do
    skip copy_spec_far_end_skip_reason.to_s if copy_spec_far_end_skip_reason
    with_copy_server do |port, client|
      user = copy_spec_username
      src = File.tempname("agesh-copy-specials")
      sinks = [] of String
      begin
        Dir.mkdir_p(src)
        assert_equal 0, LibC.mkfifo(File.join(src, "pipe"), 0o600)
        chardev = File.join(src, "zero")
        major, minor = 1, 5
        dev = (minor & 0xff) | ((major & 0xff) << 8) | ((minor & ~0xff) << 12)
        chardev_possible = 0 == LibC.mknod(chardev, LibC::S_IFCHR | 0o666, dev)

        pull_into = ->(args : Array(String)) do
          sink = File.tempname("agesh-copy-sink")
          Dir.mkdir_p(sink)
          sinks << sink
          plan = AgeSh::CopyCLI::DirectPlan.new(false, "127.0.0.1", port, user, sink, "#{src}/")
          assert_equal 0, AgeSh::CopyCLI.run_direct_copy(copy_spec_options(user, port, args), plan, client.next)
          sink
        end

        # The default flags create neither the fifo nor a device node.
        plain = pull_into.call([] of String)
        refute File.exists?(File.join(plain, "pipe"))
        refute File.exists?(File.join(plain, "zero"))

        # An explicit -D still creates them.
        devices = pull_into.call(["-D"])
        assert File.exists?(File.join(devices, "pipe"))
        assert File.exists?(File.join(devices, "zero")) if chardev_possible

        # --no-D takes -D away again.
        off = pull_into.call(["-D", "--no-D"])
        refute File.exists?(File.join(off, "pipe"))
      ensure
        FileUtils.rm_rf(src) rescue nil
        sinks.each { |sink| FileUtils.rm_rf(sink) rescue nil }
      end
    end
  end

  it "refuses a source the far end does not hold, with a failure status" do
    skip copy_spec_far_end_skip_reason.to_s if copy_spec_far_end_skip_reason
    with_copy_server do |port, client|
      user = copy_spec_username
      dir = File.tempname("agesh-copy-missing")
      Dir.mkdir_p(dir)
      begin
        plan = AgeSh::CopyCLI::DirectPlan.new(false, "127.0.0.1", port, user, dir, File.join(dir, "absent"))
        refute_equal 0, AgeSh::CopyCLI.run_direct_copy(copy_spec_options(user, port), plan, client.next)
      ensure
        FileUtils.rm_rf(dir) rescue nil
      end
    end
  end

  it "returns the far end's own 255 when the remote program exits with it" do
    skip copy_spec_far_end_skip_reason.to_s if copy_spec_far_end_skip_reason
    with_copy_server do |port, client|
      user = copy_spec_username
      dir = File.tempname("agesh-copy-255")
      Dir.mkdir_p(dir)
      src = File.tempname("agesh-copy-255-src")
      buffer = IO::Memory.new
      previous = AgeSh::CopyCLI.error_io
      AgeSh::CopyCLI.error_io = buffer
      begin
        Dir.mkdir_p(src)
        # A far end that dies before the core's handshake gets anywhere, but
        # the session still reports its status: a real 255 must come back as
        # the copy's status, not pass for "no status reported" (issue #168).
        script = File.join(dir, "exit-255")
        File.write(script, "#!/bin/sh\nexit 255\n")
        File.chmod(script, 0o755)
        options = copy_spec_options(user, port, ["--rsync-path=#{script}"])
        plan = AgeSh::CopyCLI::DirectPlan.new(true, "127.0.0.1", port, user, "#{src}/", "#{dir}/remote")
        assert_equal 255, AgeSh::CopyCLI.run_direct_copy(options, plan, client.next)
        assert_includes buffer.to_s, "(exit status 255)"
      ensure
        AgeSh::CopyCLI.error_io = previous
        FileUtils.rm_rf(dir) rescue nil
        FileUtils.rm_rf(src) rescue nil
      end
    end
  end
end
