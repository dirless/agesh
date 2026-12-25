require "../support/copy_helpers"
require "../../src/cli/copy.cr"

# Interoperability with the stock rsync, in both directions:
#
# * age-cp pushes to and pulls from a host whose far end is stock `rsync
#   --server` (the `--rsync-path=rsync` form), run by the agesh session;
# * stock rsync pushes to and pulls from a host whose far end is this port's
#   server mode: rsync's `--rsh` is a script that tunnels to the server mode of
#   a built age-cp, which is what `rsync --rsh=age-cp` does with stock rsync on
#   the far end.
#
# Both need the stock rsync installed, and the far end's processes (a Crystal
# program, or rsync's receiver, which forks) must fit under RLIMIT_NPROC. The
# specs skip visibly when either is missing.

# Runs `program` and waits for it without blocking the fibers that serve the
# connection of the copy, which run in this process.
private def interop_run(program : String, args : Array(String)) : Int32
  process = Process.new(program, args, output: Process::Redirect::Inherit, error: Process::Redirect::Inherit)
  until process.terminated?
    sleep 10.milliseconds
  end
  process.wait.exit_code
end

# Builds the age-cp binary once for a spec run, in `dir`. The tunnel the
# `--rsh` script starts is that binary, not this spec binary.
private def interop_build_age_cp(dir : String) : String
  out = File.join(dir, "age-cp")
  source = File.expand_path("../../src/cli/copy_main.cr", __DIR__)
  status = Process.run("crystal", ["build", source, "-o", out],
    output: Process::Redirect::Inherit, error: Process::Redirect::Inherit)
  raise "could not build age-cp for the interop specs" unless status.success?
  out
end

# The `--rsh` script rsync runs as `rsh [-l user] host rsync --server ...`: it
# starts the tunnel to the far end with the age-cp server mode in place of the
# stock program the words name. The far end is run by absolute path, because
# the session's PATH is fixed and does not hold the build directory.
private def interop_rsh(dir : String, age_cp : String, port : Int32, identity : String) : String
  path = File.join(dir, "rsh")
  File.write(path, <<-SH)
    #!/bin/sh
    login=""
    if [ "$1" = -l ]; then login="-l $2"; shift 2; fi
    host="$1"
    shift
    if [ "$1" = rsync ]; then shift; fi
    exec "#{age_cp}" $login -p #{port} -i "#{identity}" "$host" -- "#{age_cp}" --rsync-server "$@"
    SH
  File.chmod(path, 0o755)
  path
end

describe "age-cp and the stock rsync" do
  it "pushes and pulls with stock rsync as the far end of age-cp" do
    skip "rsync is not installed" unless AgeSh::ExecSession.command_exists?("rsync")
    skip copy_spec_far_end_skip_reason.to_s if copy_spec_far_end_skip_reason

    with_copy_server do |port, client|
      user = copy_spec_username
      src = File.tempname("agesh-interop-src")
      back = File.tempname("agesh-interop-back")
      remote = File.tempname("agesh-interop-remote")
      begin
        copy_spec_make_tree(src)
        options = copy_spec_options(user, port, ["-a", "--rsync-path=rsync"])

        push = AgeSh::CopyCLI::DirectPlan.new(true, "127.0.0.1", port, user, "#{src}/", remote)
        assert_equal 0, AgeSh::CopyCLI.run_direct_copy(options, push, client.identity)
        assert_equal copy_spec_snapshot(src), copy_spec_snapshot(remote)

        Dir.mkdir_p(back)
        pull = AgeSh::CopyCLI::DirectPlan.new(false, "127.0.0.1", port, user, back, "#{remote}/")
        assert_equal 0, AgeSh::CopyCLI.run_direct_copy(options, pull, client.identity)
        assert_equal copy_spec_snapshot(src), copy_spec_snapshot(back)
      ensure
        FileUtils.rm_rf(src) rescue nil
        FileUtils.rm_rf(back) rescue nil
        FileUtils.rm_rf(remote) rescue nil
      end
    end
  end

  it "takes a push and serves a pull from stock rsync, through the age-cp server mode" do
    skip "rsync is not installed" unless AgeSh::ExecSession.command_exists?("rsync")
    skip copy_spec_far_end_skip_reason.to_s if copy_spec_far_end_skip_reason

    dir = File.tempname("agesh-interop-tools")
    Dir.mkdir_p(dir, 0o700)
    begin
      age_cp = interop_build_age_cp(dir)
      with_copy_server do |port, client|
        user = copy_spec_username
        rsh = interop_rsh(dir, age_cp, port, client.path)
        src = File.join(dir, "src")
        back = File.join(dir, "back")
        remote = File.join(dir, "remote")
        copy_spec_make_tree(src)

        assert_equal 0, interop_run("rsync", ["-a", "--rsh=#{rsh}", "#{src}/", "#{user}@127.0.0.1:#{remote}/"])
        assert_equal copy_spec_snapshot(src), copy_spec_snapshot(remote)

        Dir.mkdir_p(back)
        assert_equal 0, interop_run("rsync", ["-a", "--rsh=#{rsh}", "#{user}@127.0.0.1:#{remote}/", "#{back}/"])
        assert_equal copy_spec_snapshot(src), copy_spec_snapshot(back)
      end
    ensure
      FileUtils.rm_rf(dir) rescue nil
    end
  end
end
