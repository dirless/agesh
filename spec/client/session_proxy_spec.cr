require "socket"
require "../support/minitest_helper"

# The server's half of a session proxy: its transport and its end of the socket.
private record FakeServer,
  transport : AgeSh::Transport::Session,
  socket : UNIXSocket do
  def send(tag : UInt8, payload : Bytes) : Nil
    AgeSh::Framer.write_frame(socket, transport.send_frame(tag, payload))
  end

  def send_padded(tag : UInt8, payload : Bytes) : Nil
    AgeSh::Framer.write_frame(socket, transport.send_padded(tag, payload))
  end
end

# Runs the client proxy against a scripted server. `input` is what local stdin
# delivers before its end; nil leaves stdin open. Returns the result and stdout.
private def run_proxy(
  input : String?,
  end_timeout : Time::Span = 5.seconds,
  &script : FakeServer ->
) : {AgeSh::Client::SessionProxy::Result, String}
  key = Random::Secure.random_bytes(32)
  client = AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Client)
  server = AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Server)
  near, far = UNIXSocket.pair
  stdin_read, stdin_write = IO.pipe
  stdout = IO::Memory.new
  if text = input
    stdin_write << text
    stdin_write.close
  end

  begin
    fake = FakeServer.new(server, far)
    spawn do
      script.call(fake)
    rescue IO::Error
    end
    result = AgeSh::Client::SessionProxy.run(client, near, stdin_read, stdout, end_timeout)
    {result, stdout.to_s}
  ensure
    near.close
    far.close
    stdin_read.close
    stdin_write.close
  end
end

describe AgeSh::Client::SessionProxy::Result do
  describe ".exit_status" do
    it "keeps the status the server reported" do
      assert_equal 3, AgeSh::Client::SessionProxy.exit_status(Result.new(3, nil))
      assert_equal 0, AgeSh::Client::SessionProxy.exit_status(Result.new(0, nil))
    end

    it "prefers a recorded proxy error over the shell's status" do
      error = IO::Error.new("write failed")

      assert_equal AgeSh::Client::SessionProxy::NO_STATUS,
        AgeSh::Client::SessionProxy.exit_status(Result.new(0, error))
      assert AgeSh::Client::SessionProxy::NO_STATUS != 0
    end

    it "has no status when the stream ended without one" do
      assert_equal AgeSh::Client::SessionProxy::NO_STATUS,
        AgeSh::Client::SessionProxy.exit_status(Result.new(nil, nil))
      assert_equal AgeSh::Client::SessionProxy::NO_STATUS,
        AgeSh::Client::SessionProxy.exit_status(Result.new(nil, IO::Error.new("cut")))
    end
  end
end

describe AgeSh::Client::SessionProxy do
  it "returns the status the server reports" do
    result, output = run_proxy(nil) do |server|
      server.send(AgeSh::Constants::TAG_DATA, "bye\n".to_slice)
      server.send(AgeSh::Constants::TAG_EXIT_CODE, Bytes[3])
    end

    assert_equal 3, result.status
    assert_nil result.error
    assert_equal "bye\n", output
  end

  it "unwraps padded records and drops chaff" do
    result, output = run_proxy(nil) do |server|
      server.send_padded(AgeSh::Constants::TAG_CHAFF, Bytes.empty)
      server.send_padded(AgeSh::Constants::TAG_DATA, "padded ".to_slice)
      server.send_padded(AgeSh::Constants::TAG_CHAFF, Bytes.empty)
      server.send_padded(AgeSh::Constants::TAG_DATA, "output".to_slice)
      server.send_padded(AgeSh::Constants::TAG_EXIT_CODE, Bytes[7])
    end

    assert_equal 7, result.status
    assert_nil result.error
    assert_equal "padded output", output
  end

  it "ends the session with an error on a malformed padded record" do
    result, output = run_proxy(nil) do |server|
      plain = Bytes.new(128, 0_u8)
      plain[0] = AgeSh::Constants::TAG_PADDED
      plain[2] = 200_u8 # longer than the record
      AgeSh::Framer.write_frame(server.socket, server.transport.send_prefaced(plain))
    end

    assert_nil result.status
    refute_nil result.error
    assert_equal "", output
  end

  it "sends its input and the end of the session as padded records" do
    seen = Channel(Array({UInt8, UInt8, String})).new(1)
    result, _ = run_proxy("hi\n") do |server|
      records = [] of {UInt8, UInt8, String}
      loop do
        frame = AgeSh::Framer.read_message(server.socket)
        raw_tag, body = server.transport.recv_record(frame)
        # Unwrap by hand: [len][inner tag][payload][zeros]
        inner = body[2]
        length = IO::ByteFormat::BigEndian.decode(UInt16, body[0, 2]).to_i
        records << {raw_tag, inner, String.new(body[3, length])}
        break if inner == AgeSh::Constants::TAG_SESSION_END
      end
      seen.send(records)
      server.send_padded(AgeSh::Constants::TAG_EXIT_CODE, Bytes[0])
    end

    assert_equal 0, result.status
    records = seen.receive
    padded = AgeSh::Constants::TAG_PADDED
    assert_equal [{padded, AgeSh::Constants::TAG_DATA, "hi\n"}, {padded, AgeSh::Constants::TAG_SESSION_END, ""}], records
  end

  it "has no status when the stream is cut between records" do
    result, output = run_proxy(nil) do |server|
      server.send(AgeSh::Constants::TAG_DATA, "partial".to_slice)
      server.socket.close
    end

    assert_nil result.status
    assert_equal "partial", output
  end

  it "has no status and an error when the stream is cut inside a record" do
    result, _ = run_proxy(nil) do |server|
      server.socket.write(Bytes[0, 0])
      server.socket.close
    end

    assert_nil result.status
    refute_nil result.error
  end

  it "waits for the status after local input has ended" do
    result, _ = run_proxy("exit 4\n") do |server|
      sleep 200.milliseconds
      server.send(AgeSh::Constants::TAG_EXIT_CODE, Bytes[4])
    end

    assert_equal 4, result.status
  end

  it "reports the recorded status when the end-timeout races the output fiber" do
    # The exit code arrives just before the timeout, so both select branches
    # can be ready at once and the timeout branch may win. The status the
    # output fiber recorded must still be the one reported. Stress it: under
    # --threads the two fibers can run on different threads, so the hand-off
    # has to survive concurrent reads and writes.
    30.times do
      result, _ = run_proxy("", end_timeout: 200.milliseconds) do |server|
        sleep 50.milliseconds
        server.send(AgeSh::Constants::TAG_EXIT_CODE, Bytes[5])
      end
      assert_equal 5, result.status
    end
  end

  it "gives up on a server that says nothing after local input has ended" do
    result, _ = run_proxy("", end_timeout: 100.milliseconds) { |_server| }

    assert_nil result.status
  end

  it "logs a flood of unknown tags once, not once per record" do
    log = IO::Memory.new
    previous = AgeSh::Logger.io
    AgeSh::Logger.io = log
    begin
      result, _output = run_proxy(nil) do |server|
        server.send(0x7F_u8, Bytes.empty)
        sleep 1.second
        server.send(0x7E_u8, Bytes.empty)
        server.send(AgeSh::Constants::TAG_EXIT_CODE, Bytes[0])
      end
    ensure
      AgeSh::Logger.io = previous
    end

    assert_equal 0, result.status
    warnings = log.to_s.lines.select(&.includes?("Unknown data channel tag"))
    assert_equal 1, warnings.size
    assert_includes warnings.first, "127"
  end
end
