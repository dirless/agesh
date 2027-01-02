require "../support/minitest_helper"

# A reader stub that captures the `dst` the pump hands it and writes a record
# into it, so the spec can see the pump's ensure zeroize the buffer. The pump
# reads one record, then the stub either ends the stream cleanly or fails like
# a truncated one.
private class StubPtyReader < AgeSh::RecordReader
  getter captured : Bytes? = nil

  def initialize(@fail_on_second : Bool)
    @first = true
    key = Random::Secure.random_bytes(32)
    super(AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Client), IO::Memory.new)
  end

  def next(dst : Bytes) : {UInt8, Bytes}?
    @captured = dst
    dst.fill(0xA5)
    if @first
      @first = false
      return {AgeSh::Constants::TAG_CHAFF, Bytes.new(0)}
    end
    raise AgeSh::Error.new("stub failure") if @fail_on_second
    nil
  end

  def wipe : Nil
  end
end

private def with_pty(&)
  master_fd, _slave_path = AgeSh::PTY.allocate
  begin
    yield master_fd
  ensure
    LibC.close(master_fd)
  end
end

private def with_loopback_pair(&)
  listener = TCPServer.new("127.0.0.1", 0)
  client = TCPSocket.new("127.0.0.1", listener.local_address.port)
  server = listener.accept
  begin
    yield server, client
  ensure
    server.close rescue nil
    client.close rescue nil
    listener.close rescue nil
  end
end

# Runs `pump_pty_input` on a real connection and waits for its fiber to end.
private class PtyInputView < AgeSh::Server::Connection
  def initialize(socket : TCPSocket)
    super(socket, AgeSh::Server::Config.new, spec_host_key)
  end

  def pump(
    reader : AgeSh::RecordReader,
    pty_io : IO::FileDescriptor,
    master_fd : Int32,
    watcher : AgeSh::Server::HangupWatcher,
    pacer : AgeSh::Pacer,
  )
    done = Channel(ProxyEnd).new(1)
    pump_pty_input(reader, pty_io, master_fd, watcher, pacer, done)
    done.receive
  end
end

private def run_pump(fail_on_second : Bool) : Bytes
  with_loopback_pair do |server_socket, _client_socket|
    with_pty do |master_fd|
      reader = StubPtyReader.new(fail_on_second)
      pacer = AgeSh::Pacer.new(
        ->(_tag : UInt8, _payload : Bytes) { },
        -> { AgeSh::Pacer::SERVER_LINGER },
        activates_on_submit: false,
      )
      watcher = AgeSh::Server::HangupWatcher.new(server_socket, -> { }, -> { })
      view = PtyInputView.new(server_socket)

      view.pump(reader, IO::FileDescriptor.new(master_fd), master_fd, watcher, pacer)

      captured = reader.captured
      raise "the pump never read a record" unless captured
      captured
    end
  end
end

describe "PTY input pump buffer zeroization" do
  it "zeroizes the receive buffer when the client's stream ends cleanly" do
    dst = run_pump(fail_on_second: false)

    assert_equal AgeSh::Constants::MAX_RECORD_SIZE, dst.size
    assert dst.all?(&.zero?), "the receive buffer must not outlive the pump"
  end

  it "zeroizes the receive buffer when the read fails" do
    dst = run_pump(fail_on_second: true)

    assert dst.all?(&.zero?), "the receive buffer must not outlive the pump"
  end
end
