require "../support/minitest_helper"

# A log whose disk is full or whose reader has gone.
private class BrokenLog < IO
  def read(slice : Bytes)
    0
  end

  def write(slice : Bytes) : Nil
    raise IO::Error.new("No space left on device")
  end
end

private def with_log(io : IO, &)
  previous = AgeSh::Logger.io
  AgeSh::Logger.io = io
  begin
    yield
  ensure
    AgeSh::Logger.io = previous
  end
end

describe AgeSh::Logger do
  it "loses a line it cannot write instead of raising" do
    with_log(BrokenLog.new) do
      AgeSh::Logger.info("one")
      AgeSh::Logger.warn("two")
      AgeSh::Logger.error("three")
    end
  end

  it "respects the configured level, error lines included" do
    io = IO::Memory.new
    previous_level = AgeSh::Logger.level
    begin
      with_log(io) do
        # Any level above ERROR mutes the log entirely, as for the other levels.
        AgeSh::Logger.level = AgeSh::Logger::ERROR + 1
        AgeSh::Logger.error("muted")
        AgeSh::Logger.level = AgeSh::Logger::ERROR
        AgeSh::Logger.error("kept")
      end
    ensure
      AgeSh::Logger.level = previous_level
    end
    assert_equal "[ERROR] kept\n", io.to_s
  end

  # One connection used to end the accept loop, and the process with it.
  it "does not end the accept loop when the log cannot be written" do
    server = TCPServer.new("127.0.0.1", 0)
    listener = AgeSh::Server::Listener.new(server, AgeSh::Server::Config.new, spec_host_key)
    ended = Channel(Exception?).new(1)
    begin
      with_log(BrokenLog.new) do
        spawn do
          listener.run
          ended.send(nil)
        rescue ex
          ended.send(ex)
        end
        2.times do
          client = TCPSocket.new("127.0.0.1", server.local_address.port)
          client.close
        end
        select
        when ex = ended.receive
          flunk "the accept loop ended: #{ex.try(&.message)}"
        when timeout(200.milliseconds)
        end
      end
    ensure
      server.close
    end
  end
end
