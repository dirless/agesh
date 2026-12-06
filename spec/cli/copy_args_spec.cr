require "../support/minitest_helper"
require "../../src/cli/copy.cr"

describe AgeSh::CopyCLI do
  describe ".parse_direct_args" do
    it "separates pass-through rsync flags from operands" do
      options = AgeSh::CopyCLI.parse_direct_args(
        ["-p", "2222", "--no-compress", "--bwlimit=1M", "src.bin", "user@host:/tmp/dst.bin"])

      assert_equal 2222, options.port
      refute options.progress?
      assert_equal ["src.bin", "user@host:/tmp/dst.bin"], options.positional
      assert_equal ["--no-compress", "--bwlimit=1M"], options.rsync_flags
    end

    it "parses -l, -i and --progress" do
      options = AgeSh::CopyCLI.parse_direct_args(
        ["-l", "bob", "-i", "/tmp/id", "--progress", "src", "bob@host:dst"])

      assert_equal "bob", options.username
      assert_equal "/tmp/id", options.identity
      assert options.progress?
    end

    it "advances past positional arguments" do
      # Regression: the parse loop used to never advance on an operand, which
      # spun forever and appended the same argument until the process was OOM
      # killed.
      options = AgeSh::CopyCLI.parse_direct_args(["one", "two", "three"])
      assert_equal ["one", "two", "three"], options.positional
    end
  end

  describe ".parse_tunnel_args" do
    it "parses -l, -p, -i and the host" do
      host, port, user, identity = AgeSh::CopyCLI.parse_tunnel_args(
        ["-l", "bob", "-p", "2222", "-i", "/tmp/id", "example.com"])

      assert_equal "example.com", host
      assert_equal 2222, port
      assert_equal "bob", user
      assert_equal "/tmp/id", identity
    end

    it "splits user@host" do
      host, _port, user, _identity = AgeSh::CopyCLI.parse_tunnel_args(["bob@example.com"])
      assert_equal "example.com", host
      assert_equal "bob", user
    end
  end
end
