require "../support/minitest_helper"

# The rules both CLIs use to split a "[user@]host[:rest]" argument. They decide
# where the user ends, where the host ends and whether the rest is a remote path
# (copy destination) or a port (bare host argument).
describe AgeSh::Address do
  it "only treats an @ before the first colon as a user separator" do
    split = AgeSh::Address.split("host:/tmp/a@b")

    assert_nil split.username
    assert_equal "host", split.host
    assert_equal "/tmp/a@b", split.remainder
  end

  it "keeps a colon inside the remote path" do
    split = AgeSh::Address.split("bob@host:/tmp/a:b")

    assert_equal "bob", split.username
    assert_equal "host", split.host
    assert_equal "/tmp/a:b", split.remainder
  end

  it "splits a port-like suffix from a plain host" do
    split = AgeSh::Address.split("bob@host:2222")

    assert_equal "bob", split.username
    assert_equal "host", split.host
    assert_equal "2222", split.remainder
  end

  it "splits at the first colon after the host, whatever the suffix looks like" do
    split = AgeSh::Address.split("host:path")

    assert_equal "host", split.host
    assert_equal "path", split.remainder
  end

  it "keeps every colon of a multi-part path in the remainder" do
    split = AgeSh::Address.split("host:dir/sub")

    assert_equal "host", split.host
    assert_equal "dir/sub", split.remainder
  end

  it "takes no remainder from a bare IPv6 literal with a digit group" do
    split = AgeSh::Address.split("::1")

    assert_nil split.username
    assert_equal "::1", split.host
    assert_nil split.remainder
  end

  it "keeps a bare IPv6 literal whole behind a user" do
    split = AgeSh::Address.split("bob@fe80::1")

    assert_equal "bob", split.username
    assert_equal "fe80::1", split.host
    assert_nil split.remainder
  end

  it "takes no remainder from a bare IPv6 literal with uppercase hex" do
    split = AgeSh::Address.split("2001:DB8::1")

    assert_nil split.username
    assert_equal "2001:DB8::1", split.host
    assert_nil split.remainder
  end

  it "recognises a spelled-out bare IPv6 literal in uppercase" do
    split = AgeSh::Address.split("2001:0DB8:ABCD:EF01:2345:6789:ABCD:EF01")

    assert_nil split.username
    assert_equal "2001:0DB8:ABCD:EF01:2345:6789:ABCD:EF01", split.host
    assert_nil split.remainder
  end

  it "unwraps a bracketed IPv6 host" do
    split = AgeSh::Address.split("[::1]")

    assert_equal "::1", split.host
    assert_nil split.remainder
  end

  it "takes a port after a bracketed IPv6 host" do
    split = AgeSh::Address.split("bob@[::1]:2222")

    assert_equal "bob", split.username
    assert_equal "::1", split.host
    assert_equal "2222", split.remainder
  end

  it "takes a remote path after a bracketed IPv6 host" do
    split = AgeSh::Address.split("[::1]:/tmp/dst")

    assert_equal "::1", split.host
    assert_equal "/tmp/dst", split.remainder
  end

  it "reports no remainder for a bare host" do
    split = AgeSh::Address.split("bob@example.com")

    assert_equal "bob", split.username
    assert_equal "example.com", split.host
    assert_nil split.remainder
  end

  it "reports the whole spec as the host when nothing splits it" do
    split = AgeSh::Address.split("dst")

    assert_nil split.username
    assert_equal "dst", split.host
    assert_nil split.remainder
  end
end
