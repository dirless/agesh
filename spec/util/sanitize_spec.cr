require "../support/minitest_helper"

# Peer-supplied text that ends up in a terminal or a log line, where a control
# character could move the cursor, recolor the output or forge a new entry.
describe AgeSh::Sanitize do
  describe ".text" do
    it "replaces control characters with a question mark" do
      assert_equal "a?b", AgeSh::Sanitize.text("a\u0007b")
      assert_equal "????", AgeSh::Sanitize.text("\u0000\u0001\u000B\u007F")
    end

    it "keeps tabs, which are ordinary layout inside a quoted line" do
      assert_equal "col1\tcol2", AgeSh::Sanitize.text("col1\tcol2")
    end

    it "replaces the characters that would move the cursor or forge output" do
      assert_equal "a?b", AgeSh::Sanitize.text("a\nb")
      assert_equal "a?b", AgeSh::Sanitize.text("a\rb")
      # ESC starts an ANSI escape sequence, which a terminal would execute.
      assert_equal "a?b", AgeSh::Sanitize.text("a\u001Bb")
      # NUL ends a C string in anything that logs through one.
      assert_equal "a?b", AgeSh::Sanitize.text("a\u0000b")
    end

    it "replaces Unicode line separators and bidirectional overrides" do
      assert_equal "a?b?c", AgeSh::Sanitize.text("a\u2028b\u2029c")
      assert_equal "a?b", AgeSh::Sanitize.text("a\u202Eb")
    end

    it "leaves ordinary UTF-8 text untouched" do
      text = "hello wörld ünïcode 日本語"

      assert_equal text, AgeSh::Sanitize.text(text)
    end

    it "clips a long value at the default limit and marks the cut" do
      long = "a" * (AgeSh::Sanitize::MAX_LENGTH + 1)

      clipped = AgeSh::Sanitize.text(long)

      assert_equal AgeSh::Sanitize::MAX_LENGTH + 3, clipped.size
      assert_equal "a" * AgeSh::Sanitize::MAX_LENGTH + "...", clipped
    end

    it "clips at an explicit smaller limit" do
      assert_equal "abc...", AgeSh::Sanitize.text("abcdef", 3)
    end

    it "does not clip a value that is exactly the limit" do
      at_limit = "a" * AgeSh::Sanitize::MAX_LENGTH

      assert_equal at_limit, AgeSh::Sanitize.text(at_limit)
    end

    it "counts characters, not bytes, when clipping UTF-8" do
      # Five two-byte characters with room for three: a byte-wise cut would
      # leave a broken sequence behind.
      assert_equal "ééé...", AgeSh::Sanitize.text("ééééé", 3)
    end

    it "maps the characters that survive the clip, not the ones that were cut" do
      # The clip happens first: the raw newline sits past the limit and never
      # reaches the mapping, so nothing in the result is marked.
      clipped = AgeSh::Sanitize.text("a" * AgeSh::Sanitize::MAX_LENGTH + "\n")

      assert_equal "a" * AgeSh::Sanitize::MAX_LENGTH + "...", clipped

      # One character earlier the newline is inside the limit, so it is mapped.
      kept = AgeSh::Sanitize.text("a" * (AgeSh::Sanitize::MAX_LENGTH - 1) + "\n")

      assert_equal AgeSh::Sanitize::MAX_LENGTH, kept.size
      assert_equal "a" * (AgeSh::Sanitize::MAX_LENGTH - 1) + "?", kept
    end
  end
end
