require "socket"
require "../support/minitest_helper"

# The server's half of a session proxy: its transport and its end of the socket.
private record FakeServer,
  transport : AgeSh::Transport::Session,
  socket : UNIXSocket do
  def send(tag : UInt8, payload : Bytes) : Nil
    AgeSh::Framer.write_frame(socket, transport.send_frame(tag, payload))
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

  it "gives up on a server that says nothing after local input has ended" do
    result, _ = run_proxy("", end_timeout: 100.milliseconds) { |_server| }

    assert_nil result.status
  end
end
