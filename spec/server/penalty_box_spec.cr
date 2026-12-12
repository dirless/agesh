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

  it "stays bounded: expired entries are evicted, otherwise a new source is not recorded" do
    clock = FakeClock.new
    box = AgeSh::Server::PenaltyBox.new(1.minute, 10.seconds, 2, clock.proc)
    box.penalize("a", 5.seconds)
    box.penalize("b", 5.seconds)
    box.penalize("c", 5.seconds).must_be_nil
    box.size.must_equal 2
    box.penalized?("c").must_equal false
    box.penalize("a", 5.seconds).wont_be_nil
    clock.advance(20.seconds)
    box.penalize("c", 5.seconds).must_equal 5.seconds
    box.size.must_equal 1
  end
end

describe AgeSh::Server::LogThrottle do
  it "lets one line per key per interval through, counting the rest" do
    clock = FakeClock.new
    throttle = AgeSh::Server::LogThrottle.new(60.seconds, 10, clock.proc)
    throttle.line("k", "m").must_equal "m"
    throttle.line("k", "m").must_be_nil
    throttle.line("k", "m").must_be_nil
    throttle.line("other", "o").must_equal "o"
    clock.advance(61.seconds)
    throttle.line("k", "m").must_equal "m (2 similar suppressed)"
  end

  it "stays bounded" do
    clock = FakeClock.new
    throttle = AgeSh::Server::LogThrottle.new(60.seconds, 2, clock.proc)
    throttle.admit("a").must_equal 0
    throttle.admit("b").must_equal 0
    throttle.admit("c").must_be_nil
    throttle.size.must_equal 2
    clock.advance(61.seconds)
    throttle.admit("c").must_equal 0
    throttle.size.must_equal 1
  end
end
