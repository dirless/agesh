require "../support/minitest_helper"
require "../../src/cli/copy.cr"

# The refusal below is exercised by re-running this spec binary in server mode,
# so the mode word is checked before anything else runs, as in copy_direct_spec.
if AgeSh::CopyCLI.server_mode?(ARGV)
  AgeSh::CopyServer.serve(ARGV[1..])
end

# The far end's server mode refuses `--max-alloc` (issue #145): a peer that
# crafts the command line itself must not raise the core's allocation ceiling
# above its one-gibibyte default. The refusal is checked before the core runs,
# so it is tested here both as a word rule and through a real process that
# enters server mode with a crafted command line.
describe "AgeSh::CopyServer --max-alloc refusal" do
  it "finds the ceiling word in either spelling" do
    assert_equal "--max-alloc=1P",
      AgeSh::CopyServer.max_alloc_word(["--server", "--max-alloc=1P", "."])
    assert_equal "--max-alloc",
      AgeSh::CopyServer.max_alloc_word(["--server", "--max-alloc"])
    assert_nil AgeSh::CopyServer.max_alloc_word(["--server", "--sender", "."])
    assert_nil AgeSh::CopyServer.max_alloc_word([] of String)
  end

  it "leaves words that merely start with the option name alone" do
    assert_nil AgeSh::CopyServer.max_alloc_word(["--max-allocs=1"])
    assert_nil AgeSh::CopyServer.max_alloc_word(["--server", "src/--max-alloc=1P"])
  end

  it "never emits the word on the argv a direct copy builds" do
    options = AgeSh::CopyCLI.parse_direct_args(["-l", "bob", "src", "host:/dst"])
    argv = AgeSh::CopyCLI.remote_argv(options, AgeSh::CopyCLI.direct_plan(options))

    assert_nil AgeSh::CopyServer.max_alloc_word(argv)
  end

  it "refuses a crafted server command line before the core runs" do
    exe = Process.executable_path || raise "no executable path"
    stdout = IO::Memory.new
    stderr = IO::Memory.new
    status = Process.run(exe, [AgeSh::CopyServer::MODE, "--max-alloc=1P"],
      output: stdout, error: stderr)

    assert_equal 1, status.exit_code
    assert_includes stderr.to_s, "--max-alloc"
    assert_includes stderr.to_s, "refusing"
  end
end
