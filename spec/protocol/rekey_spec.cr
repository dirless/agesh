require "socket"
require "../support/minitest_helper"

# The sink of a spec without a socket: it records what would be written and
# runs the switch at once, as the writer's lock would.
private class RecordingSink
  include AgeSh::Rekey::Sink

  getter sent = [] of {UInt8, Bytes}

  def send_rekey(tag : UInt8, payload : Bytes, & : ->) : Bool
    @sent << {tag, payload.dup}
    yield
    true
  end
end

# A sink whose write waits until the spec lets it go, like a write to a peer
# that is not reading.
private class StalledSink
  include AgeSh::Rekey::Sink

  getter sent = [] of {UInt8, Bytes}
  getter release = Channel(Nil).new

  def send_rekey(tag : UInt8, payload : Bytes, & : ->) : Bool
    @release.receive
    @sent << {tag, payload.dup}
    yield
    true
  end
end

private class SpecClock
  getter now = Time.instant

  def advance(span : Time::Span) : Nil
    @now += span
  end

  def proc : -> Time::Instant
    -> { @now }
  end
end

private def rekey_sessions
  key = Random::Secure.random_bytes(32)
  {AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Client),
   AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Server)}
end

private def ignore_failure : Exception -> Nil
  ->(_ex : Exception) { nil }
end

private def rekey_policy(interval : Time::Span = 1.hour, bytes : UInt64 = UInt64::MAX, min_gap : Time::Span = 10.seconds, check : Time::Span = 10.seconds)
  AgeSh::Rekey::Policy.new(interval, bytes, min_gap, check)
end

# A fresh ephemeral encapsulation key, as a client sends it.
private def fresh_encapsulation_key : Bytes
  seed = Random::Secure.random_bytes(32)
  AgeSh::Crypto::PQKey.expand(seed).public_key
end

private def eventually(timeout : Time::Span = 5.seconds, &condition : -> Bool) : Bool
  deadline = Time.instant + timeout
  until condition.call
    return false if Time.instant > deadline
    sleep 2.milliseconds
  end
  true
end

private REQUEST = AgeSh::Constants::TAG_REKEY_REQUEST
private REPLY   = AgeSh::Constants::TAG_REKEY_REPLY
private DONE    = AgeSh::Constants::TAG_REKEY_DONE

# One exchange between a client and a server end that write into recording
# sinks, with nothing in flight. Returns when both ends have switched.
private def run_exchange(client, client_sink, server, server_sink, clock : SpecClock, gap : Time::Span) : Nil
  clock.advance(gap)
  before = client_sink.sent.size
  replies = server_sink.sent.size
  raise "the client should have started an exchange" unless client.request_if_due
  tag, ek = client_sink.sent[before]
  raise "expected a request, got #{tag}" unless tag == REQUEST
  server.handle(tag, ek)
  raise "the server did not reply" unless eventually { server_sink.sent.size > replies }
  client.handle(REPLY, server_sink.sent.last[1])
  raise "the client did not send the done" unless eventually { client_sink.sent.last[0] == DONE }
  server.handle(DONE, Bytes.empty)
end

describe AgeSh::Rekey do
  describe "an exchange" do
    it "leaves both ends with the same keys in both directions" do
      client_t, server_t = rekey_sessions
      clock = SpecClock.new
      client_sink = RecordingSink.new
      server_sink = RecordingSink.new
      client = AgeSh::Rekey::Client.new(client_t, client_sink, ignore_failure, rekey_policy(interval: 1.minute), clock.proc)
      server = AgeSh::Rekey::Server.new(server_t, server_sink, ignore_failure, 5.seconds, clock.proc)

      run_exchange(client, client_sink, server, server_sink, clock, 2.minutes)

      assert_equal "up", String.new(server_t.recv.decrypt(client_t.send.encrypt("up".to_slice)))
      assert_equal "down", String.new(client_t.recv.decrypt(server_t.send.encrypt("down".to_slice)))
      assert_equal 1, client.exchanges
      assert_equal 1, server.exchanges
    end

    it "can be repeated, and each exchange mixes in new material" do
      client_t, server_t = rekey_sessions
      clock = SpecClock.new
      client_sink = RecordingSink.new
      server_sink = RecordingSink.new
      client = AgeSh::Rekey::Client.new(client_t, client_sink, ignore_failure, rekey_policy(interval: 1.minute), clock.proc)
      server = AgeSh::Rekey::Server.new(server_t, server_sink, ignore_failure, 5.seconds, clock.proc)

      4.times do |i|
        run_exchange(client, client_sink, server, server_sink, clock, 2.minutes)
        assert_equal "up #{i}", String.new(server_t.recv.decrypt(client_t.send.encrypt("up #{i}".to_slice)))
        assert_equal "down #{i}", String.new(client_t.recv.decrypt(server_t.send.encrypt("down #{i}".to_slice)))
      end
      requests = client_sink.sent.select { |tag, _| tag == REQUEST }.map(&.[1])
      assert_equal 4, requests.uniq.size
    end

    it "uses exact sizes on the wire" do
      client_t, server_t = rekey_sessions
      clock = SpecClock.new
      client_sink = RecordingSink.new
      server_sink = RecordingSink.new
      client = AgeSh::Rekey::Client.new(client_t, client_sink, ignore_failure, rekey_policy(interval: 1.minute), clock.proc)
      server = AgeSh::Rekey::Server.new(server_t, server_sink, ignore_failure, 5.seconds, clock.proc)

      run_exchange(client, client_sink, server, server_sink, clock, 2.minutes)

      assert_equal [AgeSh::Crypto::PQKey::PUBLIC_KEY_SIZE, 0], client_sink.sent.map(&.[1].size)
      assert_equal [AgeSh::Crypto::PQKey::CIPHERTEXT_SIZE], server_sink.sent.map(&.[1].size)
    end
  end

  describe "the client's triggers" do
    it "starts after the interval and not before" do
      client_t, _ = rekey_sessions
      clock = SpecClock.new
      client = AgeSh::Rekey::Client.new(client_t, RecordingSink.new, ignore_failure, rekey_policy(interval: 1.hour), clock.proc)

      clock.advance(59.minutes)
      refute client.due?
      clock.advance(2.minutes)
      assert client.due?
    end

    it "starts after the traffic limit, counting both directions" do
      client_t, server_t = rekey_sessions
      clock = SpecClock.new
      client = AgeSh::Rekey::Client.new(client_t, RecordingSink.new, ignore_failure, rekey_policy(bytes: 4000_u64), clock.proc)
      clock.advance(1.minute)

      refute client.due?
      server_t.recv.decrypt(client_t.send.encrypt(Bytes.new(1000)))
      refute client.due?
      client_t.recv.decrypt(server_t.send.encrypt(Bytes.new(3000)))
      assert client.due?
    end

    it "never starts sooner than the minimum gap after the last exchange, whatever the counters say" do
      client_t, server_t = rekey_sessions
      clock = SpecClock.new
      client_sink = RecordingSink.new
      server_sink = RecordingSink.new
      policy = rekey_policy(interval: 1.second, bytes: 1_u64, min_gap: 10.seconds)
      client = AgeSh::Rekey::Client.new(client_t, client_sink, ignore_failure, policy, clock.proc)
      server = AgeSh::Rekey::Server.new(server_t, server_sink, ignore_failure, 5.seconds, clock.proc)

      clock.advance(5.seconds)
      refute client.due?, "not 10 s into the session yet"
      run_exchange(client, client_sink, server, server_sink, clock, 6.seconds)
      server_t.recv.decrypt(client_t.send.encrypt(Bytes.new(100)))

      clock.advance(9.seconds)
      refute client.due?
      clock.advance(2.seconds)
      assert client.due?
    end

    it "keeps one exchange in flight and waits for the next after it finished" do
      client_t, _ = rekey_sessions
      clock = SpecClock.new
      sink = RecordingSink.new
      client = AgeSh::Rekey::Client.new(client_t, sink, ignore_failure, rekey_policy(interval: 1.minute), clock.proc)

      clock.advance(2.minutes)
      assert client.request_if_due
      clock.advance(2.minutes)
      refute client.due?
      refute client.request_if_due
      assert_equal 1, sink.sent.size
    end

    it "checks on a timer and stops with its channel" do
      client_t, _ = rekey_sessions
      sink = RecordingSink.new
      policy = rekey_policy(interval: 1.millisecond, min_gap: 1.millisecond, check: 2.milliseconds)
      client = AgeSh::Rekey::Client.new(client_t, sink, ignore_failure, policy)
      stop = Channel(Nil).new
      client.start(stop)

      assert eventually { sink.sent.size == 1 }
      stop.close
      sleep 20.milliseconds
      # The request is still unanswered, so nothing else is started; and the
      # timer is gone, which a second look would not tell, so check the channel.
      assert_equal 1, sink.sent.size
      client.wipe
    end

    it "reports a failed write of the timer to the failure callback" do
      client_t, _ = rekey_sessions
      sink = FailingSink.new
      failures = Channel(Exception).new(1)
      policy = rekey_policy(interval: 1.millisecond, min_gap: 1.millisecond, check: 2.milliseconds)
      client = AgeSh::Rekey::Client.new(client_t, sink, ->(ex : Exception) { failures.send(ex); nil }, policy)
      stop = Channel(Nil).new
      client.start(stop)

      select
      when ex = failures.receive
        assert ex.is_a?(IO::Error)
      when timeout(5.seconds)
        flunk "the failure was not reported"
      end
      stop.close
      client.wipe
    end
  end

  describe "the server's limits" do
    def server_with(sink = RecordingSink.new, clock = SpecClock.new, gap = 5.seconds)
      _, server_t = rekey_sessions
      {AgeSh::Rekey::Server.new(server_t, sink, ignore_failure, gap, clock.proc), sink, clock}
    end

    it "answers a request with the ciphertext" do
      server, sink, _ = server_with
      server.handle(REQUEST, fresh_encapsulation_key)

      assert eventually { sink.sent.size == 1 }
      assert_equal REPLY, sink.sent[0][0]
    end

    it "refuses a request while one is in flight" do
      server, sink, clock = server_with
      server.handle(REQUEST, fresh_encapsulation_key)
      assert eventually { sink.sent.size == 1 }

      clock.advance(1.minute)
      assert_raises_message(AgeSh::Error, /in flight/) { server.handle(REQUEST, fresh_encapsulation_key) }
    end

    it "refuses a request sooner than the minimum gap after the last" do
      server, sink, clock = server_with
      server.handle(REQUEST, fresh_encapsulation_key)
      assert eventually { sink.sent.size == 1 }
      server.handle(DONE, Bytes.empty)

      clock.advance(4.seconds)
      assert_raises_message(AgeSh::Error, /too soon/) { server.handle(REQUEST, fresh_encapsulation_key) }
    end

    it "accepts a request once the gap has passed" do
      server, sink, clock = server_with
      server.handle(REQUEST, fresh_encapsulation_key)
      assert eventually { sink.sent.size == 1 }
      server.handle(DONE, Bytes.empty)

      clock.advance(6.seconds)
      server.handle(REQUEST, fresh_encapsulation_key)
      assert eventually { sink.sent.size == 2 }
    end

    it "refuses a done without an exchange" do
      server, _, _ = server_with
      assert_raises_message(AgeSh::Error, /without a request/) { server.handle(DONE, Bytes.empty) }
    end

    it "refuses a second done" do
      server, sink, _ = server_with
      server.handle(REQUEST, fresh_encapsulation_key)
      assert eventually { sink.sent.size == 1 }
      server.handle(DONE, Bytes.empty)
      assert_raises_message(AgeSh::Error, /without a request/) { server.handle(DONE, Bytes.empty) }
    end

    it "refuses a done that carries a payload" do
      server, sink, _ = server_with
      server.handle(REQUEST, fresh_encapsulation_key)
      assert eventually { sink.sent.size == 1 }
      assert_raises_message(AgeSh::Error, /not empty/) { server.handle(DONE, Bytes.new(1)) }
    end

    it "refuses a request of the wrong size" do
      server, sink, _ = server_with
      size = AgeSh::Crypto::PQKey::PUBLIC_KEY_SIZE
      [0, 1, size - 1, size + 1, 2 * size].each do |wrong|
        assert_raises_message(AgeSh::Error, /wrong size/) { server.handle(REQUEST, Bytes.new(wrong)) }
      end
      assert_empty sink.sent
    end

    it "gives one uniform error when the key exchange fails" do
      server, sink, _ = server_with
      error = assert_raises(AgeSh::Error) do
        server.handle(REQUEST, Bytes.new(AgeSh::Crypto::PQKey::PUBLIC_KEY_SIZE, 0xFF_u8))
      end
      assert_equal AgeSh::Crypto::PQKey::REJECTED, error.message
      assert_empty sink.sent
    end

    it "refuses a reply and any other tag from a client" do
      server, _, _ = server_with
      assert_raises_message(AgeSh::Error, /Unexpected/) { server.handle(REPLY, Bytes.new(AgeSh::Crypto::PQKey::CIPHERTEXT_SIZE)) }
      assert_raises_message(AgeSh::Error, /Unexpected/) { server.handle(0x42_u8, Bytes.empty) }
    end

    it "does not wait for the reply to be written" do
      _, server_t = rekey_sessions
      sink = StalledSink.new
      server = AgeSh::Rekey::Server.new(server_t, sink, ignore_failure)

      # The reader's call returns while the write is still stalled.
      server.handle(REQUEST, fresh_encapsulation_key)
      assert_empty sink.sent
      sink.release.send(nil)
      assert eventually { sink.sent.size == 1 }
    end

    it "keeps the secret out of reach after the session is wiped" do
      server, sink, _ = server_with
      server.handle(REQUEST, fresh_encapsulation_key)
      assert eventually { sink.sent.size == 1 }
      server.wipe
      assert_raises_message(AgeSh::Error, /without a request/) { server.handle(DONE, Bytes.empty) }
    end

    it "drops a request that arrives after the session is wiped" do
      server, sink, _ = server_with
      server.wipe
      server.handle(REQUEST, fresh_encapsulation_key)
      sleep 20.milliseconds
      assert_empty sink.sent
      assert_raises_message(AgeSh::Error, /without a request/) { server.handle(DONE, Bytes.empty) }
    end
  end

  describe "the client's strictness" do
    def client_with(sink = RecordingSink.new)
      client_t, server_t = rekey_sessions
      clock = SpecClock.new
      client = AgeSh::Rekey::Client.new(client_t, sink, ignore_failure, rekey_policy(interval: 1.minute), clock.proc)
      clock.advance(2.minutes)
      {client, sink, client_t, server_t}
    end

    def reply_for(request : Bytes) : Bytes
      _, ct = AgeSh::Crypto::PQKey.encap(request)
      ct
    end

    it "refuses an unsolicited reply" do
      client, _, _, _ = client_with
      reply = Bytes.new(AgeSh::Crypto::PQKey::CIPHERTEXT_SIZE)
      assert_raises_message(AgeSh::Error, /Unsolicited/) { client.handle(REPLY, reply) }
    end

    it "refuses a duplicate reply" do
      client, sink, _, _ = client_with
      assert client.request_if_due
      reply = reply_for(sink.sent[0][1])
      client.handle(REPLY, reply)
      assert_raises_message(AgeSh::Error, /Unsolicited/) { client.handle(REPLY, reply) }
    end

    it "refuses a reply of the wrong size, without touching its key" do
      [0, AgeSh::Crypto::PQKey::CIPHERTEXT_SIZE - 1, AgeSh::Crypto::PQKey::CIPHERTEXT_SIZE + 1].each do |size|
        client, _, client_t, server_t = client_with
        assert client.request_if_due
        assert_raises(AgeSh::Error) { client.handle(REPLY, Bytes.new(size)) }
        assert_equal "x", String.new(client_t.recv.decrypt(server_t.send.encrypt("x".to_slice)))
      end
    end

    it "raises without writing a done when the receive switch fails" do
      client_t, _ = rekey_sessions
      clock = SpecClock.new
      sink = RecordingSink.new
      failures = [] of Exception
      client = AgeSh::Rekey::Client.new(
        client_t, sink, ->(ex : Exception) { failures << ex; nil },
        rekey_policy(interval: 1.minute), clock.proc)
      clock.advance(2.minutes)
      assert client.request_if_due
      secret, ct = AgeSh::Crypto::PQKey.encap(sink.sent[0][1])
      client_t.recv.wipe
      assert_raises_message(AgeSh::Error, /wiped/) { client.handle(REPLY, ct) }
      # The failure came before the done's fiber started: nothing was written
      # and the failure callback never ran.
      assert_equal [REQUEST], sink.sent.map { |entry| entry[0] }
      assert_empty failures
      Age::Secure.zeroize(secret)
    end

    it "refuses a request or done from the server, and a reply before it asked" do
      client, _, _, _ = client_with
      assert_raises_message(AgeSh::Error, /Unexpected/) { client.handle(REQUEST, Bytes.new(AgeSh::Crypto::PQKey::PUBLIC_KEY_SIZE)) }
      assert_raises_message(AgeSh::Error, /Unexpected/) { client.handle(DONE, Bytes.empty) }
    end

    it "switches its receive key at once and does not wait for the done to be written" do
      sink = StalledSink.new
      client, _, client_t, server_t = client_with(sink)
      # The request itself needs the write to go through.
      spawn { client.request_if_due }
      sink.release.send(nil)
      assert eventually { sink.sent.size == 1 }
      request = sink.sent[0][1]
      secret, ct = AgeSh::Crypto::PQKey.encap(request)
      binding = AgeSh::Rekey.binding(request, ct)

      client.handle(REPLY, ct)

      # Server records after the reply are sealed with the new key, and open.
      server_t.send.rekey(secret, binding)
      assert_equal "after", String.new(client_t.recv.decrypt(server_t.send.encrypt("after".to_slice)))
      # The done is still stalled, so the client's send key is the old one.
      assert_equal 1, sink.sent.size
      assert_equal "old", String.new(server_t.recv.decrypt(client_t.send.encrypt("old".to_slice)))
      sink.release.send(nil)
      assert eventually { sink.sent.size == 2 }
      assert_equal DONE, sink.sent[1][0]
    end

    it "wipes a pending ephemeral key and refuses its reply afterwards" do
      client, sink, _, _ = client_with
      assert client.request_if_due
      reply = reply_for(sink.sent[0][1])
      client.wipe
      assert_raises(AgeSh::Error) { client.handle(REPLY, reply) }
    end

    it "gives the ephemeral key back when the writer drops the request" do
      client_t, _ = rekey_sessions
      clock = SpecClock.new
      client = AgeSh::Rekey::Client.new(client_t, DroppingSink.new, ignore_failure, rekey_policy(interval: 1.minute), clock.proc)
      clock.advance(2.minutes)

      # The writer dropped the record because the session has ended: the
      # exchange did not start, and the stage went back to Idle.
      refute client.request_if_due
      assert client.due?
      assert_raises_message(AgeSh::Error, /Unsolicited/) { client.handle(REPLY, Bytes.new(AgeSh::Crypto::PQKey::CIPHERTEXT_SIZE)) }
    end
  end
end

private class FailingSink
  include AgeSh::Rekey::Sink

  def send_rekey(tag : UInt8, payload : Bytes, & : ->) : Bool
    raise IO::Error.new("Broken pipe")
  end
end

# A sink of a writer whose session has ended: it drops the record instead of
# writing it.
private class DroppingSink
  include AgeSh::Rekey::Sink

  def send_rekey(tag : UInt8, payload : Bytes, & : ->) : Bool
    false
  end
end

# What a reader does with the rekey records on the wire.
describe "rekey records in the record reader" do
  def written(sender, tag, payload)
    io = IO::Memory.new
    AgeSh::Framer.write_frame(io, sender.send_padded(tag, payload))
    io
  end

  it "hands them to the handler and never to the caller" do
    sender, receiver = rekey_sessions
    seen = [] of {UInt8, Bytes}
    handler = SeenHandler.new(seen)
    io = IO::Memory.new
    AgeSh::Framer.write_frame(io, sender.send_padded(AgeSh::Constants::TAG_DATA, "one".to_slice))
    AgeSh::Framer.write_frame(io, sender.send_padded(DONE, Bytes.empty))
    AgeSh::Framer.write_frame(io, sender.send_padded(AgeSh::Constants::TAG_DATA, "two".to_slice))
    io.rewind
    reader = AgeSh::RecordReader.new(receiver, io, handler)
    dst = Bytes.new(AgeSh::Constants::MAX_RECORD_SIZE)

    first = reader.next(dst) || flunk "expected a record"
    assert_equal "one", String.new(first[1])
    second = reader.next(dst) || flunk "expected a record"
    assert_equal "two", String.new(second[1])
    assert_nil reader.next(dst)
    assert_equal [{DONE, Bytes.empty}], seen
  end

  it "refuses them without a handler" do
    sender, receiver = rekey_sessions
    [REQUEST, REPLY, DONE].each do |tag|
      io = written(sender, tag, Bytes.empty)
      io.rewind
      reader = AgeSh::RecordReader.new(receiver, io)
      assert_raises_message(AgeSh::Error, /outside a running session/) { reader.next(Bytes.new(AgeSh::Constants::MAX_RECORD_SIZE)) }
      sender, receiver = rekey_sessions
    end
  end

  it "refuses them outside a padded record" do
    sender, receiver = rekey_sessions
    seen = [] of {UInt8, Bytes}
    io = IO::Memory.new
    AgeSh::Framer.write_frame(io, sender.send_frame(DONE, Bytes.empty))
    io.rewind
    reader = AgeSh::RecordReader.new(receiver, io, SeenHandler.new(seen))
    assert_raises_message(AgeSh::Error, /outside a padded/) { reader.next(Bytes.new(AgeSh::Constants::MAX_RECORD_SIZE)) }
    assert_empty seen
  end

  it "carries the wrapped payload of a request in a padded record of the size its bucket gives" do
    sender, _ = rekey_sessions
    request = sender.send_padded(REQUEST, Bytes.new(AgeSh::Crypto::PQKey::PUBLIC_KEY_SIZE)).size
    reply = sender.send_padded(REPLY, Bytes.new(AgeSh::Crypto::PQKey::CIPHERTEXT_SIZE)).size
    done = sender.send_padded(DONE, Bytes.empty).size
    overhead = AgeSh::Framer::FRAME_HEADER_SIZE + AgeSh::Transport::TAG_SIZE
    assert_equal 2048 + overhead, request
    assert_equal 2048 + overhead, reply
    assert_equal 128 + overhead, done
  end
end

private class SeenHandler
  include AgeSh::Rekey::Handler

  def initialize(@seen : Array({UInt8, Bytes}))
  end

  def handle(tag : UInt8, payload : Bytes) : Nil
    @seen << {tag, payload.dup}
  end
end

# A loopback TCP connection, closed at the end of the block. Its buffers are
# small: a rekey record waits behind everything already queued, and megabytes of
# that take an unoptimized build many seconds to decrypt.
private def rekey_tcp_pair(&block : (TCPSocket, TCPSocket ->)) : Nil
  listener = TCPServer.new("127.0.0.1", 0)
  listener.recv_buffer_size = 64 * 1024
  client = TCPSocket.new("127.0.0.1", listener.local_address.port)
  server = listener.accept
  {client, server}.each do |socket|
    socket.send_buffer_size = 64 * 1024
    socket.recv_buffer_size = 64 * 1024
  end
  begin
    block.call(client, server)
  ensure
    client.close rescue nil
    server.close rescue nil
    listener.close rescue nil
  end
end

# One end of a connection under load: a fiber sends numbered records as fast as
# the socket takes them, a second one reads and checks the sequence. Either
# fails the spec's run by recording the error.
private class LoadedEnd
  getter received = 0
  getter errors = [] of Exception

  def initialize(@name : String, @send_record : Proc(UInt8, Bytes, Nil), @reader : AgeSh::RecordReader)
    @sent = 0
    @running = true
  end

  def start_sending : Nil
    spawn do
      payload = Bytes.new(AgeSh::Constants::MAX_PAYLOAD_SIZE - 4096)
      while @running
        # Alternate big records, which fill the socket, and small padded ones.
        size = @sent.odd? ? 40 : payload.size
        IO::ByteFormat::BigEndian.encode(@sent.to_u64, payload[0, 8])
        @send_record.call(AgeSh::Constants::TAG_DATA, payload[0, size])
        @sent += 1
      end
    rescue ex
      @errors << ex if @running && !ex.is_a?(IO::Error)
    end
  end

  def start_receiving : Nil
    spawn do
      dst = Bytes.new(AgeSh::Constants::MAX_RECORD_SIZE)
      while record = @reader.next(dst)
        tag, payload = record
        next unless tag == AgeSh::Constants::TAG_DATA
        sequence = IO::ByteFormat::BigEndian.decode(UInt64, payload[0, 8])
        raise "#{@name}: record #{sequence} arrived as number #{@received}" unless sequence == @received
        @received += 1
      end
    rescue ex
      @errors << ex if @running && !ex.is_a?(IO::Error)
    end
  end

  def stop : Nil
    @running = false
  end
end

describe "rekeying under load" do
  it "keeps both ends in step across several exchanges with records in flight in both directions" do
    key = Random::Secure.random_bytes(32)
    client_t = AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Client)
    server_t = AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Server)

    rekey_tcp_pair do |client_socket, server_socket|
      writer = AgeSh::Client::Writer.new(client_t, client_socket)
      channel = AgeSh::Server::DataChannel.new(server_t, server_socket)
      failures = [] of Exception
      on_failure = ->(ex : Exception) { failures << ex; nil }
      policy = rekey_policy(interval: 40.milliseconds, min_gap: 25.milliseconds, check: 5.milliseconds)
      client_rekey = AgeSh::Rekey::Client.new(client_t, writer, on_failure, policy)
      server_rekey = AgeSh::Rekey::Server.new(server_t, channel, on_failure, 10.milliseconds)
      stop = Channel(Nil).new

      client_end = LoadedEnd.new("client", ->(tag : UInt8, payload : Bytes) { writer.send_padded(tag, payload) },
        AgeSh::RecordReader.new(client_t, client_socket, client_rekey))
      server_end = LoadedEnd.new("server", ->(tag : UInt8, payload : Bytes) { channel.send_padded(tag, payload) },
        AgeSh::RecordReader.new(server_t, server_socket, server_rekey))

      client_end.start_receiving
      server_end.start_receiving
      client_end.start_sending
      server_end.start_sending
      client_rekey.start(stop)

      done = eventually(20.seconds) { client_rekey.exchanges >= 4 && server_rekey.exchanges >= 4 }
      client_end.stop
      server_end.stop
      stop.close
      client_socket.close
      server_socket.close
      client_rekey.wipe
      server_rekey.wipe

      assert done, "only #{client_rekey.exchanges}/#{server_rekey.exchanges} exchanges finished"
      assert_empty client_end.errors.map(&.message)
      assert_empty server_end.errors.map(&.message)
      assert client_end.received > 10
      assert server_end.received > 10
    end
  end

  it "does not deadlock when both directions are full and nobody is reading" do
    key = Random::Secure.random_bytes(32)
    client_t = AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Client)
    server_t = AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Server)

    rekey_tcp_pair do |client_socket, server_socket|
      writer = AgeSh::Client::Writer.new(client_t, client_socket)
      channel = AgeSh::Server::DataChannel.new(server_t, server_socket)
      on_failure = ->(_ex : Exception) { nil }
      policy = rekey_policy(interval: 1.millisecond, min_gap: 1.millisecond, check: 2.milliseconds)
      client_rekey = AgeSh::Rekey::Client.new(client_t, writer, on_failure, policy)
      server_rekey = AgeSh::Rekey::Server.new(server_t, channel, on_failure, 1.millisecond)
      stop = Channel(Nil).new

      # Both ends send until the sockets are full, while neither reads.
      client_end = LoadedEnd.new("client", ->(tag : UInt8, payload : Bytes) { writer.send_padded(tag, payload) },
        AgeSh::RecordReader.new(client_t, client_socket, client_rekey))
      server_end = LoadedEnd.new("server", ->(tag : UInt8, payload : Bytes) { channel.send_padded(tag, payload) },
        AgeSh::RecordReader.new(server_t, server_socket, server_rekey))
      client_end.start_sending
      server_end.start_sending
      client_rekey.start(stop)
      sleep 300.milliseconds

      # Now the readers start. A reader that waited for its reply to be written
      # would be stuck behind a peer that does the same, and nothing finishes.
      client_end.start_receiving
      server_end.start_receiving

      done = eventually(20.seconds) { client_rekey.exchanges >= 3 && server_rekey.exchanges >= 3 }
      client_end.stop
      server_end.stop
      stop.close
      client_socket.close
      server_socket.close
      client_rekey.wipe
      server_rekey.wipe

      assert done, "only #{client_rekey.exchanges}/#{server_rekey.exchanges} exchanges finished"
      assert_empty client_end.errors.map(&.message)
      assert_empty server_end.errors.map(&.message)
    end
  end

  it "drops the reply of a rekey record that arrives after the session ended" do
    key = Random::Secure.random_bytes(32)
    client_t = AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Client)
    server_t = AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Server)

    rekey_tcp_pair do |client_socket, server_socket|
      channel = AgeSh::Server::DataChannel.new(server_t, server_socket)
      failures = Channel(Exception).new(4)
      server_rekey = AgeSh::Rekey::Server.new(server_t, channel, ->(ex : Exception) { failures.send(ex); nil }, 1.millisecond)

      # The server has said everything it had to say and closed its end.
      channel.send_padded(AgeSh::Constants::TAG_EXIT_CODE, Bytes[3])
      server_socket.close

      # A late request still gets handled without an error, but its reply is
      # dropped: the client stops reading at the exit code, so nothing may
      # trail it, and a dropped reply is not a failed write to report.
      server_rekey.handle(REQUEST, fresh_encapsulation_key)
      select
      when ex = failures.receive
        flunk "the dropped reply reported #{ex.class}"
      when timeout(1.seconds)
      end

      # What the server wrote is still readable by the client, and the exit
      # code is the last record.
      reader = AgeSh::RecordReader.new(client_t, client_socket)
      tag, payload = reader.next(Bytes.new(AgeSh::Constants::MAX_RECORD_SIZE)) || flunk "expected the exit code"
      assert_equal AgeSh::Constants::TAG_EXIT_CODE, tag
      assert_equal Bytes[3], payload
      assert_nil reader.next(Bytes.new(AgeSh::Constants::MAX_RECORD_SIZE))
    end
  end
end
