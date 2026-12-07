require "../support/minitest_helper"

describe AgeSh::Server::Config do
  it "defaults to the documented limits" do
    config = AgeSh::Server::Config.new

    assert_equal "0.0.0.0", config.bind_address
    assert_equal AgeSh::Constants::DEFAULT_PORT, config.port
    assert_equal 30.seconds, config.protocol_timeout
    assert_equal 64, config.max_connections
  end

  it "takes its own bind address, deadline and limit" do
    config = AgeSh::Server::Config.new("127.0.0.1", 2222, 5.seconds, 4)

    assert_equal "127.0.0.1", config.bind_address
    assert_equal 2222, config.port
    assert_equal 5.seconds, config.protocol_timeout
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
