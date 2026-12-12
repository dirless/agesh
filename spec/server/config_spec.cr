require "../support/minitest_helper"

describe AgeSh::Server::Config do
  it "defaults to the documented limits" do
    config = AgeSh::Server::Config.new
    assert_equal "/etc/nologin", config.nologin_path

    assert_equal "0.0.0.0", config.bind_address
    assert_equal AgeSh::Constants::DEFAULT_PORT, config.port
    assert_equal 30.seconds, config.protocol_timeout
    assert_equal 120.seconds, config.protocol_deadline
    assert_equal 64, config.max_connections
    assert_equal 8, config.max_connections_per_address
    assert_equal 32, config.max_unauthenticated
    assert_equal 3, config.max_unauthenticated_per_address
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
end

describe AgeSh::Server::PreAuthSlot do
  it "releases both slots exactly once" do
    total = AgeSh::Server::ConnectionLimiter.new(2)
    sources = AgeSh::Server::AddressLimiter.new(2)
    first = AgeSh::Server::PreAuthSlot.try_acquire(total, sources, "a") || raise "no slot"
    AgeSh::Server::PreAuthSlot.try_acquire(total, sources, "a") || raise "no slot"

    first.release
    first.release

    assert_equal 1, sources.count("a")
    assert total.try_acquire
    refute total.try_acquire
  end

  it "takes neither slot when the shared cap is full" do
    total = AgeSh::Server::ConnectionLimiter.new(1)
    sources = AgeSh::Server::AddressLimiter.new(1)
    assert total.try_acquire

    assert_nil AgeSh::Server::PreAuthSlot.try_acquire(total, sources, "a")
    assert_equal 0, sources.count("a")
  end
end
