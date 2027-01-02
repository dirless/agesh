require "../support/minitest_helper"

# A clock the spec moves by hand.
private class FakeClock
  getter now = Time.instant

  def advance(span : Time::Span) : Nil
    @now += span
  end

  def proc : Proc(Time::Instant)
    -> { @now }
  end
end

describe AgeSh::Server::SourceKey do
  it "counts IPv4 by address" do
    AgeSh::Server::SourceKey.of("192.0.2.7").must_equal "192.0.2.7"
  end

  it "groups IPv6 by a /48 prefix by default" do
    a = AgeSh::Server::SourceKey.of("2001:db8:1:2:aaaa::1")
    b = AgeSh::Server::SourceKey.of("2001:db8:1:2:bbbb:cccc:dddd:eeee")
    a.must_equal b
    # A different /64 inside the same /48 is still one source.
    AgeSh::Server::SourceKey.of("2001:db8:1:3::1").must_equal a
    # A different /48 is a different source.
    AgeSh::Server::SourceKey.of("2001:db8:2::1").wont_equal a
  end

  it "groups IPv6 by a configurable prefix" do
    prefix = AgeSh::Server::SourceKey.of("2001:db8:1:2:aaaa::1", 56)
    AgeSh::Server::SourceKey.of("2001:db8:1:2:bbbb::1", 56).must_equal prefix
    # A different /56 inside the same /48.
    AgeSh::Server::SourceKey.of("2001:db8:1:8000::1", 56).wont_equal prefix
    # The old /64 grouping is still available: these differ within their /64.
    AgeSh::Server::SourceKey.of("2001:db8:1:2:aaaa::1", 64)
      .wont_equal AgeSh::Server::SourceKey.of("2001:db8:1:3::1", 64)
    assert_raises(ArgumentError) { AgeSh::Server::SourceKey.of("2001:db8::1", 0) }
    assert_raises(ArgumentError) { AgeSh::Server::SourceKey.of("2001:db8::1", 129) }
    # Narrower than /32 would pool whole IPv6 allocations into one source,
    # and /128 names a single address: neither groups anything usable.
    assert_raises(ArgumentError) { AgeSh::Server::SourceKey.of("2001:db8::1", 3) }
    assert_raises(ArgumentError) { AgeSh::Server::SourceKey.of("2001:db8::1", 128) }
    # The bounds themselves still group.
    AgeSh::Server::SourceKey.of("2001:db8::1", 32)
      .must_equal AgeSh::Server::SourceKey.of("2001:db8:ffff::1", 32)
    AgeSh::Server::SourceKey.of("2001:db8::1", 127).wont_equal AgeSh::Server::SourceKey.of("2001:db8::2", 127)
  end

  it "masks IPv6 by prefixes that are not a multiple of 8" do
    # A prefix whose remainder is not zero used to raise OverflowError while
    # the boundary byte was masked, so every IPv6 connection was refused. The
    # top `rest` bits of the boundary byte must survive, everything below zeroed.
    addr = "2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff"
    # Prefix 1 is refused by the 32..127 range; the smallest valid non-multiple
    # of 8 is 33.
    assert_raises(ArgumentError) { AgeSh::Server::SourceKey.of(addr, 1) }
    AgeSh::Server::SourceKey.of(addr, 33)
      .must_equal "20010db8800000000000000000000000/33"
    AgeSh::Server::SourceKey.of(addr, 53)
      .must_equal "20010db8aaaab8000000000000000000/53"
    AgeSh::Server::SourceKey.of(addr, 60)
      .must_equal "20010db8aaaabbb00000000000000000/60"
    AgeSh::Server::SourceKey.of(addr, 121)
      .must_equal "20010db8aaaabbbbccccddddeeeeff80/121"
  end

  it "groups IPv6 by a prefix with a partial boundary byte" do
    # Two addresses that agree on the first 53 bits share a source; a bit just
    # past the boundary separates them.
    a = AgeSh::Server::SourceKey.of("2001:db8:aaaa:b800::1", 53)
    AgeSh::Server::SourceKey.of("2001:db8:aaaa:b8ff::2", 53).must_equal a
    AgeSh::Server::SourceKey.of("2001:db8:aaaa:b000::1", 53).wont_equal a
  end

  it "treats an IPv4-mapped IPv6 address as the IPv4 address" do
    AgeSh::Server::SourceKey.of("::ffff:192.0.2.7").must_equal "192.0.2.7"
  end

  it "knows loopback" do
    AgeSh::Server::SourceKey.loopback?("127.0.0.1").must_equal true
    AgeSh::Server::SourceKey.loopback?("::1").must_equal true
    AgeSh::Server::SourceKey.loopback?("::ffff:127.0.0.1").must_equal true
    AgeSh::Server::SourceKey.loopback?("192.0.2.1").must_equal false
    # Same /48 as ::1, but not loopback.
    AgeSh::Server::SourceKey.loopback?("::2").must_equal false
    AgeSh::Server::SourceKey.loopback?("::").must_equal false
  end
end

describe AgeSh::Server::PenaltyBox do
  it "penalizes for the base time, then doubles up to the cap" do
    clock = FakeClock.new
    box = AgeSh::Server::PenaltyBox.new(20.seconds, 1.minute, 10, clock.proc)
    box.penalized?("a").must_equal false
    box.penalize("a", 5.seconds).must_equal 5.seconds
    box.penalized?("a").must_equal true
    clock.advance(6.seconds)
    box.penalized?("a").must_equal false
    box.penalize("a", 5.seconds).must_equal 10.seconds
    clock.advance(11.seconds)
    box.penalize("a", 5.seconds).must_equal 20.seconds
    clock.advance(21.seconds)
    box.penalize("a", 5.seconds).must_equal 20.seconds
  end

  it "does not double a non-escalating penalty from a remembered streak" do
    clock = FakeClock.new
    box = AgeSh::Server::PenaltyBox.new(20.seconds, 10.minutes, 10, clock.proc)
    box.penalize("a", 5.seconds).must_equal 5.seconds
    box.penalize("a", 5.seconds).must_equal 10.seconds
    # Two offenses are remembered; an eviction victim's penalty is the base
    # wait, not base doubled per remembered offense.
    box.penalize("a", 5.seconds, escalating: false).must_equal 5.seconds
  end

  it "never shortens a live penalty with a non-escalating offense" do
    clock = FakeClock.new
    box = AgeSh::Server::PenaltyBox.new(1.minute, 10.minutes, 10, clock.proc)
    box.penalize("a", 5.seconds).must_equal 5.seconds
    box.penalize("a", 5.seconds).must_equal 10.seconds
    box.penalize("a", 5.seconds).must_equal 20.seconds
    # An eviction-driven base penalty must not cut the active 20s penalty
    # back to 5s; the remembered streak still does not double it.
    box.penalize("a", 5.seconds, escalating: false).must_equal 5.seconds
    clock.advance(15.seconds)
    box.penalized?("a").must_equal true
    clock.advance(6.seconds)
    box.penalized?("a").must_equal false
  end

  it "forgets a quiet source" do
    clock = FakeClock.new
    box = AgeSh::Server::PenaltyBox.new(1.minute, 30.seconds, 10, clock.proc)
    box.penalize("a", 5.seconds)
    clock.advance(36.seconds)
    box.penalize("a", 5.seconds).must_equal 5.seconds
  end

  it "stays bounded: expired entries are swept, new offences are refused" do
    clock = FakeClock.new
    box = AgeSh::Server::PenaltyBox.new(1.minute, 10.seconds, 2, clock.proc)
    box.penalize("a", 5.seconds)
    box.penalize("b", 20.seconds)
    box.size.must_equal 2
    # The table is full and nothing has expired: the new offence is refused
    # and the active penalties stay.
    box.penalize("c", 5.seconds).must_be_nil
    box.penalized?("a").must_equal true
    box.penalized?("b").must_equal true
    # Once "a" is expired and forgotten it is swept, and the next offence fits.
    clock.advance(16.seconds)
    box.penalize("c", 5.seconds).must_equal 5.seconds
    box.size.must_equal 2
    box.penalized?("b").must_equal true
    box.penalized?("c").must_equal true
  end

  it "never drops an active penalty to make room" do
    clock = FakeClock.new
    box = AgeSh::Server::PenaltyBox.new(1.minute, 10.seconds, 3, clock.proc)
    box.penalize("a", 5.seconds)
    box.penalize("b", 30.seconds)
    box.penalize("c", 45.seconds)
    box.size.must_equal 3
    # A flood of new sources must not shake the shortest, still-active
    # penalties loose: they are refused instead.
    10.times { |i| box.penalize("flood#{i}", 5.seconds).must_be_nil }
    box.penalized?("a").must_equal true
    box.penalized?("b").must_equal true
    box.penalized?("c").must_equal true
    box.size.must_equal 3
  end

  it "refuses new offences on a full table without evicting in batches" do
    clock = FakeClock.new
    box = AgeSh::Server::PenaltyBox.new(1.hour, 1.hour, 1600, clock.proc)
    1600.times { |i| box.penalize("s#{i}", (i + 1).seconds) }
    box.size.must_equal 1600

    # Nothing expires within the hour, so every new offence is refused and
    # every kept entry is still penalized.
    box.penalize("new", 5.seconds).must_be_nil
    99.times { |i| box.penalize("n#{i}", 5.seconds).must_be_nil }
    box.size.must_equal 1600
    1600.times { |i| box.penalized?("s#{i}").must_equal true }
  end

  it "costs little per offence when the table is full" do
    box = AgeSh::Server::PenaltyBox.new(1.hour, 1.hour, 65536)
    65536.times { |i| box.penalize("s#{i}", 1.minute) }

    elapsed = Time.measure { 65536.times { |i| box.penalize("t#{i}", 1.minute) } }

    # A scan per refused offence would take minutes; the sweep is skipped
    # until something can expire. Generous bound for slow CI.
    assert elapsed < 20.seconds, "65536 offences on a full table took #{elapsed}"
    assert box.size <= 65536
  end
end
