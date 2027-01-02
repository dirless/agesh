require "system/user"
require "../support/minitest_helper"

# Real listener over loopback with small limits. Loopback has one source per
# 127.x.y.z address, so a spec gets as many sources as it likes.

private class EvictionClock
  getter now = Time.instant

  def advance(span : Time::Span) : Nil
    @now += span
  end

  def proc : Proc(Time::Instant)
    -> { @now }
  end
end

# Connects from `source`, one loopback address.
private def connect_from(source : String, port : Int32) : Socket
  socket = Socket.tcp(Socket::Family::INET)
  socket.bind(Socket::IPAddress.new(source, 0))
  socket.connect(Socket::IPAddress.new("127.0.0.1", port))
  socket
rescue ex
  socket.try(&.close) rescue nil
  raise ex
end

# True if the server cut the connection (EOF or reset) within `wait`.
private def closed_by_server?(client : Socket, wait : Time::Span = 2.seconds) : Bool
  client.read_timeout = wait
  client.read(Bytes.new(1)) == 0
rescue IO::TimeoutError
  false
rescue IO::Error
  true
end

# Whether the server still holds the (silent) connection open.
private def held_open?(client : Socket) : Bool
  !closed_by_server?(client, 150.milliseconds)
end

private def log_in(socket : Socket, host_key : AgeSh::Server::HostKey::Key, identity : AgeSh::Client::Identity) : Nil
  socket.read_timeout = 5.seconds
  result = AgeSh::Handshake.client(socket, host_key.public_bytes)
  AgeSh::Authentication.client(
    result.transport, socket, result.transcript, System::User.find_by(id: LibC.getuid.to_s).username, identity
  )
end

private class Harness
  getter port : Int32
  getter clients = [] of Socket
  getter host_key : AgeSh::Server::HostKey::Key
  getter identity : AgeSh::Client::Identity
  @dir : String
  @path : String

  def initialize(config : AgeSh::Server::Config, clock : Proc(Time::Instant) = -> { Time.instant })
    @host_key = spec_host_key
    @identity = spec_identity
    # The key file lives in its own private directory, standing in for
    # ~/.age: directly in /tmp it would make /tmp the .age directory, which
    # the sticky exemption no longer covers.
    @dir = File.tempname("agesh-evict-keys")
    Dir.mkdir(@dir, 0o700)
    @path = File.join(@dir, "authorized_keys")
    File.write(@path, "#{@identity.public_key}\n")
    File.chmod(@path, 0o600)
    paths = Proc(String, {String, LibC::UidT}?).new { |_name| {@path, LibC.getuid} }
    @server = TCPServer.new("127.0.0.1", 0)
    @port = @server.local_address.port
    listener = AgeSh::Server::Listener.new(@server, config, @host_key, paths, clock)
    spawn { listener.run }
  end

  def connect(source : String) : Socket
    client = connect_from(source, @port)
    @clients << client
    client
  end

  def login(source : String) : Socket
    client = connect(source)
    # Authentication.client wipes the identity's private key once the
    # challenge has been opened, so every login proves with a fresh identity
    # whose public key is appended to the authorized_keys file first.
    identity = spec_identity
    File.open(@path, "a") do |file|
      file.puts(identity.public_key)
    end
    log_in(client, @host_key, identity)
    client
  end

  def close : Nil
    @clients.each { |client| client.close rescue nil }
    @server.close rescue nil
    File.delete(@path)
    Dir.delete(@dir)
  end
end

private def with_harness(config : AgeSh::Server::Config, clock : Proc(Time::Instant) = -> { Time.instant }, &)
  harness = Harness.new(config, clock)
  spec_quiesced_log do
    yield harness
  ensure
    harness.close
  end
end

private def small(
  preauth_timeout = AgeSh::Server::Config::PREAUTH_TIMEOUT,
  preauth_deadline = AgeSh::Server::Config::PREAUTH_DEADLINE,
  penalize_loopback = false,
  penalty_auth_failure = AgeSh::Server::Config::PENALTY_AUTH_FAILURE,
  penalty_timeout = AgeSh::Server::Config::PENALTY_TIMEOUT,
) : AgeSh::Server::Config
  AgeSh::Server::Config.new(
    max_unauthenticated: 4, max_unauthenticated_per_address: 2,
    preauth_timeout: preauth_timeout, preauth_deadline: preauth_deadline,
    penalize_loopback: penalize_loopback, penalty_auth_failure: penalty_auth_failure,
    penalty_timeout: penalty_timeout)
end

describe "pre-authentication eviction" do
  it "lets a real login in when silent connections fill every slot" do
    with_harness(small) do |harness|
      silent = [] of Socket
      2.times { silent << harness.connect("127.0.0.2") }
      2.times { silent << harness.connect("127.0.0.3") }
      silent.each { |client| assert held_open?(client) }

      session = harness.login("127.0.0.4")

      # The oldest connection of the first source made room.
      assert closed_by_server?(silent[0])
      assert held_open?(session)
    end
  end

  # Sessions and silent peers together can fill the overall cap while the
  # unauthenticated one still has room.
  it "lets a login in when sessions and silent peers fill every overall slot" do
    config = AgeSh::Server::Config.new(max_connections: 3, max_unauthenticated: 4, max_unauthenticated_per_address: 2)
    with_harness(config) do |harness|
      first = harness.login("127.0.0.2")
      silent = (3..4).map { |i| harness.connect("127.0.0.#{i}") }
      silent.each { |client| assert held_open?(client) }

      second = harness.login("127.0.0.5")
      assert closed_by_server?(silent[0])
      third = harness.login("127.0.0.6")
      assert closed_by_server?(silent[1])

      # Nobody is left to evict, so the cap itself still holds.
      assert closed_by_server?(harness.connect("127.0.0.7"))
      [first, second, third].each { |session| assert held_open?(session) }

      # Exactly three slots come back: none lost and none made up.
      harness.clients.each(&.close)
      sleep 500.milliseconds
      sessions = (10..12).map { |i| harness.login("127.0.0.#{i}") }
      assert closed_by_server?(harness.connect("127.0.0.20"))
      sessions.each { |session| assert held_open?(session) }
    end
  end

  it "still refuses a source over its own share" do
    with_harness(small) do |harness|
      2.times { assert held_open?(harness.connect("127.0.0.2")) }
      assert closed_by_server?(harness.connect("127.0.0.2"))
    end
  end

  it "never evicts an authenticated session" do
    with_harness(small) do |harness|
      session = harness.login("127.0.0.2")
      flood = (3..40).map { |i| harness.connect("127.0.0.#{i}") }

      assert held_open?(session)
      # Only the last few of the flood are still waiting.
      assert closed_by_server?(flood.first)
      assert held_open?(flood.last)
    end
  end

  it "gives every slot back after many evictions" do
    with_harness(small) do |harness|
      60.times { |i| harness.connect("127.0.0.#{2 + i % 20}") }
      harness.clients.each(&.close)
      sleep 300.milliseconds

      # A leaked slot would leave fewer than four of these held.
      fresh = (0...4).map { |i| harness.connect("127.0.1.#{i}") }
      fresh.each { |client| assert held_open?(client) }
      assert closed_by_server?(harness.connect("127.0.1.9")) == false
    end
  end

  it "penalizes an old victim and spares a young one" do
    clock = EvictionClock.new
    config = AgeSh::Server::Config.new(
      max_unauthenticated: 2, max_unauthenticated_per_address: 1, penalize_loopback: true,
      penalty_auth_failure: 1.hour, penalty_timeout: 1.hour)
    with_harness(config, clock.proc) do |harness|
      old = harness.connect("127.0.0.2")
      sleep 100.milliseconds
      clock.advance(5.seconds)
      young = harness.connect("127.0.0.3")
      sleep 100.milliseconds
      clock.advance(500.milliseconds)

      harness.connect("127.0.0.4") # evicts the old one
      assert closed_by_server?(old)
      harness.connect("127.0.0.5") # evicts the young one
      assert closed_by_server?(young)
      sleep 200.milliseconds

      assert closed_by_server?(harness.connect("127.0.0.2"), 500.milliseconds), "the old victim was not penalized"
      assert held_open?(harness.connect("127.0.0.3")), "the young victim was penalized"
    end
  end

  # A group of sources can keep the pool full of connections younger than the
  # eviction grace, so every eviction is forgiven and no source is ever
  # penalized: penalty-free pre-auth churn. The newcomer of a forgiven eviction
  # pays the base penalty instead, so the churn costs something.
  it "charges the newcomer of a forgiven eviction the base penalty" do
    clock = EvictionClock.new
    config = AgeSh::Server::Config.new(
      max_unauthenticated: 2, max_unauthenticated_per_address: 1, penalize_loopback: true,
      penalty_auth_failure: 1.hour, penalty_timeout: 1.hour)
    with_harness(config, clock.proc) do |harness|
      victim = harness.connect("127.0.0.2")
      harness.connect("127.0.0.3")
      newcomer = harness.connect("127.0.0.4") # evicts the young victim
      assert closed_by_server?(victim)
      assert held_open?(newcomer)
      sleep 200.milliseconds

      # The forgiven eviction was not free for the newcomer's source.
      assert closed_by_server?(harness.connect("127.0.0.4"), 500.milliseconds),
        "the newcomer of a forgiven eviction was not penalized"

      newcomer.close
      sleep 300.milliseconds

      # The grace still spares the evicted victim's source.
      assert held_open?(harness.connect("127.0.0.2")),
        "the forgiven victim's source was penalized after all"
    end
  end

  # An attacker with many source identities can arrange evictions of one chosen
  # victim. The eviction penalty must not double per arranged eviction, or the
  # victim walks to the sticky cap and stays locked out.
  it "does not let arranged evictions escalate a victim toward the cap" do
    clock = EvictionClock.new
    config = AgeSh::Server::Config.new(
      max_unauthenticated: 4, max_unauthenticated_per_address: 1, penalize_loopback: true,
      penalty_auth_failure: 1.minute, penalty_timeout: 1.minute)
    with_harness(config, clock.proc) do |harness|
      # Round one: the victim starts first, three younger single-slot sources
      # fill the pool, and one more connection evicts the oldest of them all.
      victim = harness.connect("127.0.0.2")
      clock.advance(3.seconds)
      fillers = (3..5).map { |i| harness.connect("127.0.0.#{i}") }
      newcomer = harness.connect("127.0.0.6")
      assert closed_by_server?(victim)
      sleep 300.milliseconds
      [newcomer, *fillers].each(&.close)
      sleep 300.milliseconds
      # Past the first penalty, but well inside the window that remembers the
      # offense, as an attacker retrying would be.
      clock.advance(1.minute + 1.second)

      # Round two: the same victim, arranged the same way from fresh sources.
      victim = harness.connect("127.0.0.2")
      clock.advance(3.seconds)
      fillers = (7..9).map { |i| harness.connect("127.0.0.#{i}") }
      newcomer = harness.connect("127.0.0.10")
      assert closed_by_server?(victim)
      sleep 300.milliseconds
      # The eviction still penalizes its victim.
      assert closed_by_server?(harness.connect("127.0.0.2"), 500.milliseconds),
        "the evicted victim was not penalized at all"
      [newcomer, *fillers].each(&.close)
      sleep 300.milliseconds

      # One base penalty after the second eviction, the source may connect
      # again: the arranged eviction did not double the wait.
      clock.advance(1.minute + 1.second)
      retrying = harness.connect("127.0.0.2")
      assert held_open?(retrying), "the arranged evictions escalated the victim's penalty"
    end
  end
end

describe "pre-authentication deadline" do
  it "closes a peer that trickles past it" do
    with_harness(small(preauth_deadline: 300.milliseconds)) do |harness|
      client = harness.connect("127.0.0.2")
      # The watchdog sweeps once a second.
      assert closed_by_server?(client, 4.seconds)
    end
  end

  it "closes a silent peer at the read timeout" do
    with_harness(small(preauth_timeout: 200.milliseconds)) do |harness|
      assert closed_by_server?(harness.connect("127.0.0.2"), 3.seconds)
    end
  end

  it "does not hold an authenticated session to it" do
    with_harness(small(preauth_deadline: 300.milliseconds, preauth_timeout: 300.milliseconds)) do |harness|
      session = harness.login("127.0.0.2")
      sleep 2.5.seconds
      assert held_open?(session)
    end
  end

  it "charges the longer penalty for a connection that ran into it" do
    config = small(
      preauth_timeout: 200.milliseconds, penalize_loopback: true,
      penalty_auth_failure: Time::Span.zero, penalty_timeout: 1.hour)
    with_harness(config) do |harness|
      assert closed_by_server?(harness.connect("127.0.0.2"), 3.seconds)
      sleep 200.milliseconds
      assert closed_by_server?(harness.connect("127.0.0.2"), 500.milliseconds)
    end
  end
end
