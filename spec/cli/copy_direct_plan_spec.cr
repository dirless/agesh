require "../support/minitest_helper"
require "../../src/cli/copy.cr"

# The direct-mode command line: which rsync switches it carries, which it
# refuses by name, how the operands make a plan, and what the far end is told.

private def direct_options(args : Array(String)) : AgeSh::CopyCLI::DirectOptions
  AgeSh::CopyCLI.parse_direct_args(["-l", "bob", "-p", "2222"] + args)
end

# The refusal a command line gets, as its message.
private def direct_refusal(args : Array(String)) : String
  AgeSh::CopyCLI.parse_direct_args(args)
  raise "expected a usage error for #{args.inspect}"
rescue error : AgeSh::UsageError
  error.message.to_s
end

private def plan_refusal(operands : Array(String)) : String
  AgeSh::CopyCLI.direct_plan(direct_options(operands))
  raise "expected a usage error for #{operands.inspect}"
rescue error : AgeSh::UsageError
  error.message.to_s
end

describe "age-cp direct switches" do
  it "copies with -az when no switch is given" do
    core = direct_options(["src", "host:dst"]).core

    assert core.recursive
    assert core.preserve_links
    assert core.preserve_perms
    assert core.preserve_times
    assert core.preserve_gids
    assert core.preserve_uids
    refute core.devices
    refute core.specials
    assert core.compress
    assert_equal core, direct_options(["-az", "src", "host:dst"]).core
  end

  it "makes device nodes and fifos opt-in: -D sets them, --no-D takes them away" do
    core = direct_options(["-D", "src", "host:dst"]).core
    assert core.devices
    assert core.specials

    off = direct_options(["-D", "--no-D", "src", "host:dst"]).core
    refute off.devices
    refute off.specials

    defaults = direct_options(["src", "host:dst"]).core
    refute defaults.devices
    refute defaults.specials
  end

  it "takes a part of the default away with --no-..., and the last switch wins" do
    core = direct_options(["--no-compress", "--no-perms", "--no-links", "src", "host:dst"]).core

    assert core.recursive
    assert core.preserve_times
    refute core.compress
    refute core.preserve_perms
    refute core.preserve_links

    assert direct_options(["--no-compress", "-z", "src", "host:dst"]).core.compress
    none = direct_options(["--no-recursive", "--no-times", "--no-group", "--no-owner", "--no-D", "src", "host:dst"]).core
    refute none.recursive || none.preserve_times || none.preserve_gids || none.preserve_uids || none.devices || none.specials
    parts = direct_options(["--no-devices", "--no-specials", "src", "host:dst"]).core
    refute parts.devices || parts.specials
  end

  it "reads the long names of the same switches" do
    core = direct_options(["--no-links", "--no-perms", "--no-times", "--no-group", "--no-owner", "--no-D", "--no-compress",
                           "--links", "--perms", "--times", "--group", "--owner", "--devices", "--specials", "--compress", "src", "host:dst"]).core

    assert core.preserve_links
    assert core.preserve_perms
    assert core.preserve_times
    assert core.preserve_gids
    assert core.preserve_uids
    assert core.devices
    assert core.specials
    assert core.compress
  end

  it "carries --safe-links to the core" do
    assert direct_options(["--safe-links", "src", "host:dst"]).core.safe_links
    refute direct_options(["src", "host:dst"]).core.safe_links
  end

  it "makes -P partial and show progress, and --partial partial alone" do
    both = direct_options(["-P", "src", "host:dst"])
    assert both.core.partial
    assert both.progress?

    partial = direct_options(["--partial", "src", "host:dst"])
    assert partial.core.partial
    refute partial.progress?
  end

  it "shows overall progress for --progress without partial files" do
    options = direct_options(["--progress", "src", "host:dst"])
    assert options.progress?
    refute options.core.partial
  end

  it "counts -v and reads -h as human-readable" do
    assert_equal 2, direct_options(["-vv", "src", "host:dst"]).verbose
    assert_equal 1, direct_options(["--verbose", "src", "host:dst"]).verbose
    assert_equal OpenRsyncCrystalCore::HumanLevel::Decimal, direct_options(["-h", "src", "host:dst"]).human
  end

  it "maps dry run, checksum, update and delete" do
    options = direct_options(["-n", "-c", "-u", "--delete", "src", "host:dst"])

    assert_equal OpenRsyncCrystalCore::DryRun::Full, options.core.dry_run
    assert options.core.checksum
    assert options.core.update
    assert_equal OpenRsyncCrystalCore::DeleteMode::Unspecified, options.core.del
  end

  it "reads the bandwidth limit in KiB unless a suffix says otherwise" do
    assert_equal 2048_i64, direct_options(["--bwlimit", "2", "src", "host:dst"]).core.bwlimit
    assert_equal 1024_i64 * 1024, direct_options(["--bwlimit=1M", "src", "host:dst"]).core.bwlimit
    assert_equal 100_i64 * 1024, direct_options(["--bwlimit=100", "src", "host:dst"]).core.bwlimit
  end

  it "refuses a bandwidth limit it cannot read" do
    assert_includes direct_refusal(["--bwlimit=fast", "src", "host:dst"]), "bwlimit"
    assert_includes direct_refusal(["--bwlimit=100b", "src", "host:dst"]), "bwlimit"
  end

  it "keeps include and exclude patterns as filter rules, in order" do
    options = direct_options(["--exclude=*.tmp", "--exclude", "cache/", "--include=keep.tmp", "src", "host:dst"])

    assert_equal 3, options.rules.rules.size
  end

  it "takes the rsync program for the far end from --rsync-path, in both spellings" do
    assert_equal "rsync", direct_options(["--rsync-path=rsync", "src", "host:dst"]).rsync_path
    assert_equal "/usr/bin/rsync", direct_options(["--rsync-path", "/usr/bin/rsync", "src", "host:dst"]).rsync_path
  end

  it "keeps age-cp's own -l, -p and -i as login, port and identity" do
    options = AgeSh::CopyCLI.parse_direct_args(["-l", "bob", "-p", "2202", "-i", "/tmp/id", "src", "host:dst"])

    assert_equal "bob", options.username
    assert_equal 2202, options.port
    assert_equal "/tmp/id", options.identity
    assert_equal ["src", "host:dst"], options.positional
  end

  it "refuses an rsync switch it does not carry, by name" do
    ["--no-whole-file", "-e", "--rsh=ssh", "-s", "--secluded-args", "--delete-after", "--protocol=30",
     "-x", "--one-file-system", "-R", "--relative", "--partial-dir=parts", "--itemize-changes",
     "--remove-source-files", "--files-from=list", "--compress-choice=zstd", "-X", "-A",
     "--no-bwlimit", "--stats", "--iconv=utf8", "--address=1.2.3.4"].each do |word|
      message = direct_refusal(["-l", "bob", word, "src", "host:dst"])
      assert_includes message, word.split('=').first, "refusal of #{word} should name it"
    end
  end

  it "refuses a letter that is not carried inside a group, and names it" do
    message = direct_refusal(["-avH", "src", "host:dst"])
    assert_includes message, "-H"
  end

  it "refuses -l inside a group, because it is the login option" do
    message = direct_refusal(["-avl", "src", "host:dst"])
    assert_includes message, "-l"
  end

  it "refuses --rsync-server anywhere but first, as an unknown option" do
    message = direct_refusal(["src", "host:dst", "--rsync-server"])
    assert_includes message, "--rsync-server"
  end

  it "refuses an option that needs a value and has none" do
    assert_includes direct_refusal(["src", "host:dst", "--rsync-path"]), "--rsync-path requires a value"
    assert_includes direct_refusal(["src", "host:dst", "--exclude"]), "--exclude requires a value"
  end
end

describe "age-cp direct plans" do
  it "plans a push when the destination is remote" do
    options = direct_options(["src", "host:/dst"])
    plan = AgeSh::CopyCLI.direct_plan(options)

    assert plan.push
    assert_equal "src", plan.local
    assert_equal "host", plan.host
    assert_equal "/dst", plan.remote
    assert_equal "bob", plan.username
    assert_equal 2222, plan.port
  end

  it "plans a pull when the source is remote" do
    plan = AgeSh::CopyCLI.direct_plan(direct_options(["bob@host:/src/file", "./dest"]))

    refute plan.push
    assert_equal "host", plan.host
    assert_equal "bob", plan.username
    assert_equal "/src/file", plan.remote
    assert_equal "./dest", plan.local
  end

  it "refuses a copy between two remote ends" do
    assert_includes plan_refusal(["a:/x", "b:/y"]), "both source and destination are remote"
  end

  it "refuses a copy between two local paths" do
    assert_includes plan_refusal(["src", "dst"]), "neither operand names a host"
  end

  it "reads a colon after a slash as part of a local path" do
    plan = AgeSh::CopyCLI.direct_plan(direct_options(["/tmp/a:b", "host:/dst"]))

    assert plan.push
    assert_equal "/tmp/a:b", plan.local
  end

  it "expands a leading ~/ on either side the way a remote shell would" do
    push = AgeSh::CopyCLI.direct_plan(direct_options(["src", "host:~/dst"]))
    assert_equal "dst", push.remote

    pull = AgeSh::CopyCLI.direct_plan(direct_options(["host:~/src", "dst"]))
    assert_equal "src", pull.remote
  end

  it "needs exactly one source and one destination" do
    assert_includes plan_refusal(["host:/x"]), "source and destination required"
    assert_includes plan_refusal(["a", "b", "host:/c"]), "too many arguments"
  end
end

describe "age-cp direct far-end argv" do
  it "runs the age-cp server mode with the words the core builds for a push" do
    options = direct_options(["-a", "src", "host:/dst"])
    argv = AgeSh::CopyCLI.remote_argv(options, AgeSh::CopyCLI.direct_plan(options))

    assert_equal ["age-cp", AgeSh::CopyServer::MODE, "--server"], argv[0, 3]
    refute argv.includes?("--sender")
    assert_equal "/dst", argv.last
  end

  it "asks for the sender role on a pull" do
    options = direct_options(["host:/src", "dst"])
    argv = AgeSh::CopyCLI.remote_argv(options, AgeSh::CopyCLI.direct_plan(options))

    assert_equal ["age-cp", AgeSh::CopyServer::MODE, "--server", "--sender"], argv[0, 4]
    assert_equal "/src", argv.last
  end

  it "runs the --rsync-path program with the same words and no mode word" do
    options = direct_options(["--rsync-path=rsync", "-a", "src", "host:/dst"])
    argv = AgeSh::CopyCLI.remote_argv(options, AgeSh::CopyCLI.direct_plan(options))

    assert_equal ["rsync", "--server"], argv[0, 2]
    refute argv.includes?(AgeSh::CopyServer::MODE)
    assert_equal "/dst", argv.last
  end

  it "names zstd and xxHash to an age-cp far end, and leaves a stock rsync to negotiate" do
    words = ->(args : Array(String)) do
      options = direct_options(args + ["src", "host:/dst"])
      AgeSh::CopyCLI.remote_argv(options, AgeSh::CopyCLI.direct_plan(options)).join(' ')
    end

    assert_includes words.call([] of String), "zstd"
    assert_includes words.call([] of String), "xxh128"
    refute_includes words.call(["--no-compress"]), "zstd"
    assert_includes words.call(["--no-compress"]), "xxh128"
    refute_includes words.call(["--rsync-path=rsync"]), "zstd"
    refute_includes words.call(["--rsync-path=rsync"]), "xxh128"
  end

  it "recognises the server mode only as the first argument" do
    assert AgeSh::CopyCLI.server_mode?([AgeSh::CopyServer::MODE, "--server", "--sender", "."])
    refute AgeSh::CopyCLI.server_mode?(["src", AgeSh::CopyServer::MODE])
    refute AgeSh::CopyCLI.server_mode?([] of String)
  end
end

describe "age-cp copy docs" do
  it "states the device and fifo choice in SECURITY.md" do
    text = File.read(File.expand_path("../../SECURITY.md", __DIR__))
    section = text[/### File copy.*\z/m] || ""

    assert_includes section, "device nodes"
    assert_includes section, "fifo"
    assert_includes section, "-D"
  end
end
