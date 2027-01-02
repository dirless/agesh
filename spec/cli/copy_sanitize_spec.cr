require "../support/copy_helpers"
require "../../src/cli/copy.cr"

# The copy path prints peer text — the names the far end's list holds, the
# errors the core raises over them, and the far end's own stderr records —
# and none of it may reach a terminal as a control byte, or a cursor moves,
# a colour spoofs, or a log line is forged. The stub sender below lists one
# entry whose name is an absolute path holding an escape sequence; the
# receiver must refuse the name, and the error it prints must carry the
# refusal, not the escape.

describe "age-cp escaping of peer text" do
  it "sanitizes a stderr record line by line" do
    cleaned = AgeSh::CopyCLI.sanitize_stderr("\e[2Jfirst\nsecond\tline\n".to_slice)
    assert_equal "?[2Jfirst\nsecond\tline\n", cleaned
  end

  it "prints a hostile sender's name without its escape bytes" do
    skip copy_spec_far_end_skip_reason.to_s if copy_spec_far_end_skip_reason
    with_copy_server do |port, client|
      user = copy_spec_username
      stub = File.tempname("agesh-stub-sender")
      File.write(stub, stub_sender)
      File.chmod(stub, 0o755)
      dest = File.tempname("agesh-copy-esc")
      Dir.mkdir_p(dest)
      buffer = IO::Memory.new
      previous = AgeSh::CopyCLI.error_io
      AgeSh::CopyCLI.error_io = buffer
      begin
        options = copy_spec_options(user, port, ["--no-compress"])
        options.age_cp = stub
        plan = AgeSh::CopyCLI::DirectPlan.new(false, "127.0.0.1", port, user, dest, "/remote")
        status = AgeSh::CopyCLI.run_direct_copy(options, plan, client.next)
      ensure
        AgeSh::CopyCLI.error_io = previous
        FileUtils.rm_rf(dest) rescue nil
        FileUtils.rm_rf(stub) rescue nil
      end

      refute_equal 0, status
      text = buffer.to_s
      assert_includes text, "absolute pathname"
      assert_includes text, "?"
      refute text.to_slice.includes?(0x1b_u8), "the escape byte reached the output raw: #{text.inspect}"
    end
  end
end

# A sender that speaks only far enough to be refused: it answers the hello
# with protocol 29 and a zero seed, then lists one entry whose name is an
# absolute path holding an escape sequence (`/\e[31mX`). The shapes are the
# core's own: 4-byte little-endian integers for the handshake, then Mplex
# framing — a little-endian header with the data tag (0x07) in the top byte
# and the payload length in the low three — around `flag, length, name`.
private def stub_sender : String
  [
    "#!/bin/sh",
    "printf '\\035\\000\\000\\000\\000\\000\\000\\000'",
    "printf '\\011\\000\\000\\007'",
    "printf '\\001\\007/\\033[31mX'",
  ].join('\n') + "\n"
end
