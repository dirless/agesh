require "../support/minitest_helper"

# Issue #91: the throttle table is bounded so a peer cannot grow it without
# limit, but the keys a peer chooses (one per source) must not evict the fixed
# forensic keys (`penalize`, `connection-error`, ...): those say what the
# server is doing to the attacker, and losing them is how a flood of fresh
# sources would blind the log. Fixed keys live in their own map.

describe AgeSh::Server::LogThrottle do
  it "admits a fixed key even when the per-source map is full of attacker keys" do
    throttle = AgeSh::Server::LogThrottle.new(60.seconds, max_keys: 4)
    4.times { |i| refute_nil throttle.admit("auth-attempt:10.0.0.#{i}") }

    assert_equal 0, throttle.admit("connection-error", forensic: true)
    assert_nil throttle.admit("connection-error", forensic: true)
  end

  it "keeps the suppressed counts of the two maps apart" do
    throttle = AgeSh::Server::LogThrottle.new(60.seconds, max_keys: 4)
    assert_equal 0, throttle.admit("auth-attempt:10.0.0.1")
    assert_nil throttle.admit("auth-attempt:10.0.0.1")
    assert_nil throttle.admit("auth-attempt:10.0.0.1")
    assert_equal 0, throttle.admit("penalize", forensic: true)
    assert_nil throttle.admit("penalize", forensic: true)
    assert_nil throttle.admit("penalize", forensic: true)

    # A further attempt on the per-source key is still swallowed, and the
    # fixed key still counts only its own.
    assert_nil throttle.admit("auth-attempt:10.0.0.1")
    assert_nil throttle.line("penalize", "Penalizing", forensic: true)
  end

  it "bounds the forensic map on its own" do
    throttle = AgeSh::Server::LogThrottle.new(60.seconds, max_keys: 2)
    assert_equal 0, throttle.admit("first", forensic: true)
    assert_equal 0, throttle.admit("second", forensic: true)
    assert_nil throttle.admit("third", forensic: true)

    # The attacker keys do not share the bound with the fixed ones.
    assert_equal 0, throttle.admit("auth-attempt:10.0.0.1")
    assert_equal 0, throttle.admit("auth-attempt:10.0.0.2")
  end

  it "still drops expired keys when a map is full" do
    now = Time.instant
    clock = -> { now }
    throttle = AgeSh::Server::LogThrottle.new(60.seconds, max_keys: 2, clock: clock)
    assert_equal 0, throttle.admit("auth-attempt:10.0.0.1")
    assert_equal 0, throttle.admit("auth-attempt:10.0.0.2")
    assert_nil throttle.admit("auth-attempt:10.0.0.3")

    now += 61.seconds
    assert_equal 0, throttle.admit("auth-attempt:10.0.0.3")
  end
end
