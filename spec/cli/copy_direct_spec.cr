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
        assert_equal 0, AgeSh::CopyCLI.run_direct_copy(options, push, client.identity)
        assert_equal copy_spec_snapshot(src), copy_spec_snapshot(remote)

        pull = AgeSh::CopyCLI::DirectPlan.new(false, "127.0.0.1", port, user, back, "#{remote}/")
        Dir.mkdir_p(back)
        assert_equal 0, AgeSh::CopyCLI.run_direct_copy(options, pull, client.identity)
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
        assert_equal 0, AgeSh::CopyCLI.run_direct_copy(copy_spec_options(user, port), plan, client.identity)
        assert_equal content, File.read(dest).to_slice
      ensure
        FileUtils.rm_rf(dir) rescue nil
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
        refute_equal 0, AgeSh::CopyCLI.run_direct_copy(copy_spec_options(user, port), plan, client.identity)
      ensure
        FileUtils.rm_rf(dir) rescue nil
      end
    end
  end
end
