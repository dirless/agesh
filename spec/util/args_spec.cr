require "../support/minitest_helper"

# The argument rules the three command-line entry points share. They return a
# value or nil (or raise UsageError) instead of exiting, which is what makes
# each binary's failure behaviour testable here.
describe AgeSh::Args do
  describe ".parse_port" do
    it "accepts every port in range" do
      assert_equal 1, AgeSh::Args.parse_port("1")
      assert_equal 2202, AgeSh::Args.parse_port("2202")
      assert_equal 65_535, AgeSh::Args.parse_port("65535")
    end

    it "rejects a missing, empty or non-numeric value" do
      assert_nil AgeSh::Args.parse_port(nil)
      assert_nil AgeSh::Args.parse_port("")
      assert_nil AgeSh::Args.parse_port("abc")
      assert_nil AgeSh::Args.parse_port("22 02")
      assert_nil AgeSh::Args.parse_port("22.02")
      assert_nil AgeSh::Args.parse_port("-1")
      assert_nil AgeSh::Args.parse_port("+22")
    end

    it "rejects a value outside 1..65535" do
      assert_nil AgeSh::Args.parse_port("0")
      assert_nil AgeSh::Args.parse_port("65536")
      assert_nil AgeSh::Args.parse_port("99999999999999999999")
    end
  end

  describe ".require_port" do
    it "returns a usable port" do
      assert_equal 2222, AgeSh::Args.require_port("-p", "2222")
    end

    it "raises a usage error for a bad value, naming the option" do
      ex = assert_raises(AgeSh::UsageError) { AgeSh::Args.require_port("-p", "abc") }
      assert_includes ex.message.to_s, "-p"
      assert_includes ex.message.to_s, "1..65535"
    end

    it "raises a usage error for a missing value instead of using the default" do
      assert_raises(AgeSh::UsageError) { AgeSh::Args.require_port("-p", nil) }
    end
  end

  describe ".require_value" do
    it "returns the value it was given" do
      assert_equal "/tmp/id", AgeSh::Args.require_value("-i", "/tmp/id")
    end

    it "raises a usage error for a missing value" do
      ex = assert_raises(AgeSh::UsageError) { AgeSh::Args.require_value("-i", nil) }
      assert_includes ex.message.to_s, "-i"
    end
  end

  describe ".split_end_of_options" do
    it "treats everything after a bare -- as positional" do
      options, positionals = AgeSh::Args.split_end_of_options(["-p", "2222", "--", "-odd.host"])

      assert_equal ["-p", "2222"], options
      assert_equal ["-odd.host"], positionals
    end

    it "keeps the whole line as options when there is no --" do
      options, positionals = AgeSh::Args.split_end_of_options(["-p", "2222", "host"])

      assert_equal ["-p", "2222", "host"], options
      assert_empty positionals
    end

    it "splits at the first -- only" do
      options, positionals = AgeSh::Args.split_end_of_options(["--", "a", "--", "b"])

      assert_empty options
      assert_equal ["a", "--", "b"], positionals
    end
  end
end
