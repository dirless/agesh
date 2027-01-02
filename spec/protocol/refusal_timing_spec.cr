require "socket"
require "../support/minitest_helper"

# One real client against the real server half, over a socket pair: the time
# from the start of the exchange to the client's verdict, and the verdict.
private def exchange(resolver : Proc(String, {String, LibC::UidT}?), identity : AgeSh::Client::Identity, step : Time::Span = AgeSh::Authentication::REFUSAL_STEP) : {Time::Span, Bool}
  left, right = UNIXSocket.pair
  key = Random::Secure.random_bytes(32)
  client = AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Client)
  server = AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Server)
  transcript = Random::Secure.random_bytes(AgeSh::Crypto::Transcript::DIGEST_SIZE)

  spawn do
    AgeSh::Authentication.server(server, right, transcript, resolver, refusal_step: step)
  rescue AgeSh::Error
  ensure
    right.close
  end

  started = Time.instant
  accepted = begin
    AgeSh::Authentication.client(client, left, transcript, "testuser", identity)
    true
  rescue AgeSh::Error
    false
  end
  {Time.instant - started, accepted}
ensure
  left.try(&.close)
end

private def keys_file(content : String, &)
  # The key file lives in its own private directory, standing in for
  # ~/.age: directly in /tmp it would make /tmp the .age directory, which
  # the sticky exemption no longer covers.
  dir = File.tempname("agesh-refusal-spec")
  Dir.mkdir(dir, 0o700)
  path = File.join(dir, "authorized_keys")
  File.write(path, "#{content}\n")
  File.chmod(path, 0o600)
  begin
    yield path
  ensure
    File.delete(path) rescue nil
    Dir.delete(dir) rescue nil
  end
end

describe "the refusal after a valid proof" do
  it "takes the same time whether the user or the key file is missing" do
    uid = LibC.getuid

    # A fresh identity per exchange: Authentication.client wipes the private
    # key once the challenge has been opened, and a wiped key cannot answer
    # the next challenge.
    unknown_user, accepted_a = exchange(->(_name : String) { nil.as({String, LibC::UidT}?) }, spec_identity)
    no_file, accepted_b = exchange(->(_name : String) { {"/nonexistent-agesh/.age/authorized_keys", uid}.as({String, LibC::UidT}?) }, spec_identity)

    [{unknown_user, accepted_a}, {no_file, accepted_b}].each do |elapsed, accepted|
      refute accepted
      assert elapsed >= 290.milliseconds, "refused after only #{elapsed.total_milliseconds}ms"
      assert elapsed < 600.milliseconds, "refused after #{elapsed.total_milliseconds}ms"
    end
    assert (unknown_user - no_file).abs < 100.milliseconds
  end

  it "takes the same time for an unlisted key, and does not delay success" do
    identity = spec_identity
    uid = LibC.getuid

    # Every exchange proves with a fresh identity: Authentication.client
    # wipes the private key once the challenge has been opened.
    keys_file(identity.public_key) do |path|
      elapsed, accepted = exchange(->(_name : String) { {path, uid}.as({String, LibC::UidT}?) }, spec_identity)
      refute accepted
      assert elapsed >= 290.milliseconds, "refused after only #{elapsed.total_milliseconds}ms"
      assert elapsed < 600.milliseconds
    end

    keys_file(identity.public_key) do |path|
      elapsed, accepted = exchange(->(_name : String) { {path, uid}.as({String, LibC::UidT}?) }, identity)
      assert accepted
      assert elapsed < 200.milliseconds, "success took #{elapsed.total_milliseconds}ms"
    end
  end

  it "waits for the next multiple when the lookup took longer" do
    slow = ->(_name : String) do
      sleep 130.milliseconds
      nil.as({String, LibC::UidT}?)
    end
    elapsed, accepted = exchange(slow, spec_identity, 100.milliseconds)
    refute accepted
    assert elapsed >= 190.milliseconds, "refused after only #{elapsed.total_milliseconds}ms"
    assert elapsed < 400.milliseconds
  end

  it "refuses at the same moment when a lookup fails" do
    failing = ->(_name : String) : {String, LibC::UidT}? do
      raise AgeSh::Server::Blocking::Failure.new("passwd lookup timed out")
    end
    elapsed, accepted = exchange(failing, spec_identity)
    refute accepted
    assert elapsed >= 290.milliseconds
    assert elapsed < 600.milliseconds
  end

  it "stops waiting for its refusal when the connection is closed" do
    left, right = UNIXSocket.pair
    key = Random::Secure.random_bytes(32)
    client = AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Client)
    server = AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Server)
    transcript = Random::Secure.random_bytes(AgeSh::Crypto::Transcript::DIGEST_SIZE)
    identity = spec_identity
    finished = Channel(Time::Instant).new(1)

    spawn do
      AgeSh::Authentication.server(server, right, transcript, ->(_name : String) { nil.as({String, LibC::UidT}?) }, refusal_step: 2.seconds)
    rescue
    ensure
      finished.send(Time.instant)
    end
    spawn do
      AgeSh::Authentication.client(client, left, transcript, "testuser", identity)
    rescue
    end

    started = Time.instant
    sleep 150.milliseconds
    right.close
    assert finished.receive - started < 1.second
    left.close
  end

  it "computes the delay as the first multiple the work has not passed" do
    step = 300.milliseconds
    assert_equal 300.milliseconds, AgeSh::Authentication.refusal_delay(0.milliseconds, step)
    assert_equal 200.milliseconds, AgeSh::Authentication.refusal_delay(100.milliseconds, step)
    assert_equal 299.milliseconds, AgeSh::Authentication.refusal_delay(301.milliseconds, step)
    assert_equal 0.milliseconds, AgeSh::Authentication.refusal_delay(300.milliseconds, step)
    assert_equal 100.milliseconds, AgeSh::Authentication.refusal_delay(800.milliseconds, step)
  end
end
