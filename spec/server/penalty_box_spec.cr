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

  it "groups IPv6 by /64" do
    a = AgeSh::Server::SourceKey.of("2001:db8:1:2:aaaa::1")
    b = AgeSh::Server::SourceKey.of("2001:db8:1:2:bbbb:cccc:dddd:eeee")
    a.must_equal b
    AgeSh::Server::SourceKey.of("2001:db8:1:3::1").wont_equal a
  end

  it "treats an IPv4-mapped IPv6 address as the IPv4 address" do
    AgeSh::Server::SourceKey.of("::ffff:192.0.2.7").must_equal "192.0.2.7"
  end

  it "knows loopback" do
    AgeSh::Server::SourceKey.loopback?("127.0.0.1").must_equal true
    AgeSh::Server::SourceKey.loopback?("::1").must_equal true
    AgeSh::Server::SourceKey.loopback?("::ffff:127.0.0.1").must_equal true
    AgeSh::Server::SourceKey.loopback?("192.0.2.1").must_equal false
    # Same /64 as ::1, but not loopback.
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

  it "forgets a quiet source" do
    clock = FakeClock.new
    box = AgeSh::Server::PenaltyBox.new(1.minute, 30.seconds, 10, clock.proc)
    box.penalize("a", 5.seconds)
    clock.advance(36.seconds)
    box.penalize("a", 5.seconds).must_equal 5.seconds
  end

  it "stays bounded: expired entries go first, then those ending soonest" do
    clock = FakeClock.new
    box = AgeSh::Server::PenaltyBox.new(1.minute, 10.seconds, 2, clock.proc)
    box.penalize("a", 5.seconds)
    box.penalize("b", 20.seconds)
    box.penalize("c", 5.seconds).must_equal 5.seconds
    box.size.must_equal 2
    # "a" ended soonest, so it made room; "b" and the new offence are kept.
    box.penalized?("a").must_equal false
    box.penalized?("b").must_equal true
    box.penalized?("c").must_equal true
    clock.advance(40.seconds)
    box.penalize("d", 5.seconds).must_equal 5.seconds
    box.size.must_equal 1
  end

  it "evicts a full table in batches, not on every offence" do
    clock = FakeClock.new
    box = AgeSh::Server::PenaltyBox.new(1.hour, 1.hour, 1600, clock.proc)
    1600.times { |i| box.penalize("s#{i}", (i + 1).seconds) }
    box.size.must_equal 1600

    box.penalize("new", 5.seconds)
    # A sixteenth went at once (100), so the next ones need no eviction.
    box.size.must_equal 1501
    box.penalized?("s0").must_equal false
    box.penalized?("s99").must_equal false
    box.penalized?("s100").must_equal true
    99.times { |i| box.penalize("n#{i}", 5.seconds) }
    box.size.must_equal 1600
    box.penalized?("s100").must_equal true
  end

  it "costs little per offence when the table is full" do
    box = AgeSh::Server::PenaltyBox.new(1.hour, 1.hour, 65536)
    65536.times { |i| box.penalize("s#{i}", 1.minute) }

    elapsed = Time.measure { 65536.times { |i| box.penalize("t#{i}", 1.minute) } }

    # Hundreds of full evictions' worth of scans would take minutes; amortized
    # batches take a fraction of a second (generous bound for slow CI).
    assert elapsed < 20.seconds, "65536 offences on a full table took #{elapsed}"
    assert box.size <= 65536
  end
end
