require "../support/minitest_helper"

describe AgeSh::Server::Config do
  it "defaults to the documented limits" do
    config = AgeSh::Server::Config.new
    assert_equal "/etc/nologin", config.nologin_path

    assert_equal "0.0.0.0", config.bind_address
    assert_equal AgeSh::Constants::DEFAULT_PORT, config.port
    assert_equal 30.seconds, config.protocol_timeout
    assert_equal 120.seconds, config.protocol_deadline
    assert_equal 10.seconds, config.preauth_timeout
    assert_equal 15.seconds, config.preauth_deadline
    assert_equal 64, config.max_connections
    assert_equal 8, config.max_connections_per_address
    assert_equal 32, config.max_unauthenticated
    assert_equal 3, config.max_unauthenticated_per_address
    assert_equal 48, config.source_ipv6_prefix
  end

  it "refuses an IPv6 source prefix outside 32..127" do
    assert_raises(ArgumentError) { AgeSh::Server::Config.new(source_ipv6_prefix: 0) }
    assert_raises(ArgumentError) { AgeSh::Server::Config.new(source_ipv6_prefix: 3) }
    assert_raises(ArgumentError) { AgeSh::Server::Config.new(source_ipv6_prefix: 31) }
    assert_raises(ArgumentError) { AgeSh::Server::Config.new(source_ipv6_prefix: 128) }
    assert_raises(ArgumentError) { AgeSh::Server::Config.new(source_ipv6_prefix: 129) }
    assert_equal 32, AgeSh::Server::Config.new(source_ipv6_prefix: 32).source_ipv6_prefix
    assert_equal 127, AgeSh::Server::Config.new(source_ipv6_prefix: 127).source_ipv6_prefix
  end

  it "takes its own bind address, deadline and limit" do
    config = AgeSh::Server::Config.new(
      "127.0.0.1", 2222, protocol_timeout: 5.seconds, protocol_deadline: 10.seconds, max_connections: 4
    )

    assert_equal "127.0.0.1", config.bind_address
    assert_equal 2222, config.port
    assert_equal 5.seconds, config.protocol_timeout
    assert_equal 10.seconds, config.protocol_deadline
    assert_equal 4, config.max_connections
  end
end

describe AgeSh::Server::ConnectionLimiter do
  it "hands out one slot per connection and then refuses" do
    limiter = AgeSh::Server::ConnectionLimiter.new(2)

    assert limiter.try_acquire
    assert limiter.try_acquire
    refute limiter.try_acquire

    limiter.release
    assert limiter.try_acquire
    refute limiter.try_acquire
  end

  it "refuses every connection once its only slot is taken" do
    limiter = AgeSh::Server::ConnectionLimiter.new(1)

    assert limiter.try_acquire
    refute limiter.try_acquire

    limiter.release
    assert limiter.try_acquire
  end

  it "rejects a limit that would never let a connection in" do
    assert_raises(ArgumentError) { AgeSh::Server::ConnectionLimiter.new(0) }
  end
end

describe AgeSh::Server::AddressLimiter do
  it "caps the connections one address may hold" do
    limiter = AgeSh::Server::AddressLimiter.new(2)

    assert limiter.try_acquire("10.0.0.1")
    assert limiter.try_acquire("10.0.0.1")
    refute limiter.try_acquire("10.0.0.1")
    # Another address is unaffected.
    assert limiter.try_acquire("10.0.0.2")

    limiter.release("10.0.0.1")
    assert limiter.try_acquire("10.0.0.1")
  end

  it "forgets an address once its last connection is released" do
    limiter = AgeSh::Server::AddressLimiter.new(1)
    limiter.try_acquire("10.0.0.9")
    assert_equal 1, limiter.count("10.0.0.9")

    limiter.release("10.0.0.9")
    assert_equal 0, limiter.count("10.0.0.9")
    assert limiter.try_acquire("10.0.0.9")
  end

  it "ignores a release for an address it never counted" do
    limiter = AgeSh::Server::AddressLimiter.new(1)
    limiter.release("10.0.0.3")
    assert_equal 0, limiter.count("10.0.0.3")
  end

  it "rejects a limit that would never let a connection in" do
    assert_raises(ArgumentError) { AgeSh::Server::AddressLimiter.new(0) }
  end

  it "counts one address-limiter slot per IPv6 source prefix" do
    limiter = AgeSh::Server::AddressLimiter.new(1)
    # Two addresses of one /48 are one source and share the single slot; a
    # different /48 is its own source.
    first = AgeSh::Server::SourceKey.of("2001:db8:1:2::1")
    same = AgeSh::Server::SourceKey.of("2001:db8:1:2::2")
    other = AgeSh::Server::SourceKey.of("2001:db8:2::1")
    first.must_equal same
    first.wont_equal other

    assert limiter.try_acquire(first)
    refute limiter.try_acquire(same)
    # A different /48 is its own source and gets its own slot.
    assert limiter.try_acquire(other)
    refute limiter.try_acquire(other)
    limiter.release(first)
    assert limiter.try_acquire(same)
  end
end

# A clock the spec moves by hand.
private class PoolClock
  getter now = Time.instant

  def advance(span : Time::Span) : Nil
    @now += span
  end

  def proc : Proc(Time::Instant)
    -> { @now }
  end
end

private def admit!(pool : AgeSh::Server::PreAuthPool, source : String) : {AgeSh::Server::PreAuthSlot, AgeSh::Server::PreAuthSlot?}
  pool.admit(source) || raise "#{source} was refused"
end

describe AgeSh::Server::PreAuthPool do
  it "releases a slot exactly once" do
    pool = AgeSh::Server::PreAuthPool.new(4, 4)
    first, _ = admit!(pool, "a")
    admit!(pool, "a")

    pool.release(first)
    pool.release(first)

    assert_equal 1, pool.count("a")
    assert_equal 1, pool.size
  end

  it "refuses a source over its share, even when the pool is full" do
    pool = AgeSh::Server::PreAuthPool.new(2, 2)
    admit!(pool, "a")
    admit!(pool, "a")

    assert_nil pool.admit("a")
    assert_equal 2, pool.size
  end

  it "evicts the oldest connection of the source with the most slots" do
    clock = PoolClock.new
    pool = AgeSh::Server::PreAuthPool.new(4, 3, clock.proc)
    oldest_b, _ = admit!(pool, "b")
    clock.advance(1.second)
    first_a, _ = admit!(pool, "a")
    clock.advance(1.second)
    admit!(pool, "a")
    admit!(pool, "c")

    _, victim = admit!(pool, "d")

    # "b" is the oldest overall, but "a" holds the most slots.
    assert victim.same?(first_a)
    assert victim.try(&.evicted?)
    refute oldest_b.evicted?
    assert_equal 4, pool.size
    assert_equal 1, pool.count("a")
    assert_equal 1, pool.count("d")
  end

  it "evicts the oldest overall on a tie" do
    clock = PoolClock.new
    pool = AgeSh::Server::PreAuthPool.new(3, 3, clock.proc)
    oldest, _ = admit!(pool, "a")
    clock.advance(1.second)
    admit!(pool, "b")
    admit!(pool, "c")

    _, victim = admit!(pool, "d")

    assert victim.same?(oldest)
  end

  it "never goes over its limits and gives every slot back" do
    pool = AgeSh::Server::PreAuthPool.new(5, 2)
    slots = [] of AgeSh::Server::PreAuthSlot
    200.times do |i|
      source = "s#{i % 7}"
      if admitted = pool.admit(source)
        slots << admitted[0]
      end
      assert pool.size <= 5
      assert pool.count(source) <= 2
    end

    slots.each { |slot| pool.release(slot) }

    assert_equal 0, pool.size
    7.times { |i| assert_equal 0, pool.count("s#{i}") }
  end

  it "does not evict a slot that was released by authenticating" do
    pool = AgeSh::Server::PreAuthPool.new(2, 2)
    authenticated, _ = admit!(pool, "a")
    admit!(pool, "b")
    pool.release(authenticated)

    _, victim = admit!(pool, "c")
    assert_nil victim
    _, victim = admit!(pool, "d")

    refute authenticated.evicted?
    assert victim.try(&.source) == "b"
  end

  it "does not blame a young victim, but blames an old one" do
    clock = PoolClock.new
    pool = AgeSh::Server::PreAuthPool.new(1, 1, clock.proc)
    admit!(pool, "a")
    clock.advance(1.second)
    _, young = admit!(pool, "b")
    clock.advance(3.seconds)
    _, old = admit!(pool, "c")

    assert young.try(&.forgiven?)
    refute old.try(&.forgiven?)
    assert old.try(&.evicted?)
  end

  it "does not hand a released slot back twice after an eviction" do
    pool = AgeSh::Server::PreAuthPool.new(1, 1)
    first, _ = admit!(pool, "a")
    admit!(pool, "b")

    pool.release(first)

    assert_equal 1, pool.size
    assert_equal 0, pool.count("a")
    assert_equal 1, pool.count("b")
  end
end
