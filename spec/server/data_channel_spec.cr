require "socket"
require "../support/minitest_helper"

# A server/client transport pair: the data channel seals with the server
# session and the client reads the records back.
private def data_channel_transports
  key = Random::Secure.random_bytes(32)
  {
    AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Server),
    AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Client),
  }
end

private def data_channel_dst
  Bytes.new(AgeSh::Constants::MAX_RECORD_SIZE)
end

# `Server::DataChannel` writes to a real TCPSocket, so the pair is a real TCP
# connection over a loopback listener rather than a fake. The listener is closed
# as soon as the connection is accepted, and both sockets at the end of the
# block, so a side blocked on a read cannot hang the suite.
private def with_tcp_pair(&block : (TCPSocket, TCPSocket ->)) : Nil
  listener = TCPServer.new("127.0.0.1", 0)
  client = TCPSocket.new("127.0.0.1", listener.local_address.port)
  server = listener.accept
  begin
    block.call(server, client)
  ensure
    server.close rescue nil
    client.close rescue nil
    listener.close rescue nil
  end
end

# A socket that records everything written to it, and can park the next write
# until the spec lets it go: a write held inside the channel's lock while other
# writers queue up behind it, the way a write to a peer that stopped reading
# does. The socket itself is never connected; nothing but `write` is used.
private class SpecSocket < TCPSocket
  getter wire = IO::Memory.new
  # Signals that the parked write has started, and lets it go.
  getter stalled = Channel(Nil).new(1)
  getter release = Channel(Nil).new
  @stall_next = false

  def initialize
    super(:inet, :stream)
  end

  # Parks the next write until `release` receives. One stall per socket.
  def stall_next_write : Nil
    @stall_next = true
  end

  def write(slice : Bytes) : Nil
    if @stall_next
      @stall_next = false
      @stalled.send(nil)
      @release.receive
    end
    @wire.write(slice)
  end
end

# Collects the tags of the rekey records a reader consumed instead of
# returning them, so a spec can tell whether one trailed the session's end.
private class CollectingRekeyHandler
  include AgeSh::Rekey::Handler

  getter seen = [] of UInt8

  def handle(tag : UInt8, payload : Bytes) : Nil
    @seen << tag
  end
end

describe AgeSh::Server::DataChannel do
  it "writes a framed record the client's reader decrypts" do
    server_transport, client_transport = data_channel_transports

    with_tcp_pair do |server_socket, client_socket|
      channel = AgeSh::Server::DataChannel.new(server_transport, server_socket)
      channel.send_frame(AgeSh::Constants::TAG_DATA, "terminal output".to_slice)

      reader = AgeSh::RecordReader.new(client_transport, client_socket)
      record = reader.next(data_channel_dst) || flunk "expected one record"
      tag, payload = record

      assert_equal AgeSh::Constants::TAG_DATA, tag
      assert_equal "terminal output", String.new(payload)
    end
  end

  it "seals a prefaced buffer without copying the tag out of it" do
    server_transport, client_transport = data_channel_transports

    with_tcp_pair do |server_socket, client_socket|
      channel = AgeSh::Server::DataChannel.new(server_transport, server_socket)

      framed = Bytes.new(1 + "command failed".bytesize)
      framed[0] = AgeSh::Constants::TAG_STDERR
      "command failed".to_slice.copy_to(framed[1, "command failed".bytesize])
      channel.send_prefaced(framed)

      reader = AgeSh::RecordReader.new(client_transport, client_socket)
      record = reader.next(data_channel_dst) || flunk "expected one record"
      tag, payload = record

      assert_equal AgeSh::Constants::TAG_STDERR, tag
      assert_equal "command failed", String.new(payload)
    end
  end

  it "pads command session records to the larger buckets" do
    server_transport, client_transport = data_channel_transports

    with_tcp_pair do |server_socket, client_socket|
      channel = AgeSh::Server::DataChannel.new(server_transport, server_socket)
      framed = Bytes.new(1 + 20_000, 'o'.ord.to_u8)
      framed[0] = AgeSh::Constants::TAG_DATA
      channel.send_bulk(framed)
      channel.send_padded(AgeSh::Constants::TAG_DATA, Bytes.empty)
      channel.send_exec(AgeSh::Constants::TAG_EXIT_CODE, Bytes[3])

      header = Bytes.new(4)
      sizes = [] of Int32
      peek = IO::Memory.new
      3.times do
        client_socket.read_fully(header)
        length = IO::ByteFormat::BigEndian.decode(UInt32, header).to_i
        sizes << length
        peek.write(header)
        body = Bytes.new(length)
        client_socket.read_fully(body)
        peek.write(body)
      end
      tag = AgeSh::Transport::TAG_SIZE
      assert_equal [20484 + tag, 128 + tag, 128 + tag], sizes

      peek.rewind
      reader = AgeSh::RecordReader.new(client_transport, peek)
      first = reader.next(data_channel_dst) || flunk "expected the data record"
      assert_equal 20_000, first[1].size
      assert_equal({AgeSh::Constants::TAG_DATA, Bytes.empty}, reader.next(data_channel_dst))
      assert_equal({AgeSh::Constants::TAG_EXIT_CODE, Bytes[3]}, reader.next(data_channel_dst))
    end
  end

  it "keeps the records in the order they were sent" do
    server_transport, client_transport = data_channel_transports

    with_tcp_pair do |server_socket, client_socket|
      channel = AgeSh::Server::DataChannel.new(server_transport, server_socket)
      channel.send_frame(AgeSh::Constants::TAG_DATA, "one".to_slice)
      channel.send_frame(AgeSh::Constants::TAG_WINDOW_RESIZE, Bytes[0, 40, 0, 120])
      channel.send_frame(AgeSh::Constants::TAG_EXIT_CODE, Bytes[7])

      reader = AgeSh::RecordReader.new(client_transport, client_socket)

      # A record sealed under the wrong nonce counter would not decrypt, so
      # reading them in order is the check that the channel serialised them.
      first = reader.next(data_channel_dst) || flunk "expected a data record"
      tag, payload = first
      assert_equal AgeSh::Constants::TAG_DATA, tag
      assert_equal "one", String.new(payload)

      second = reader.next(data_channel_dst) || flunk "expected a resize record"
      tag, payload = second
      assert_equal AgeSh::Constants::TAG_WINDOW_RESIZE, tag
      assert_equal Bytes[0, 40, 0, 120], payload

      third = reader.next(data_channel_dst) || flunk "expected an exit code record"
      tag, payload = third
      assert_equal AgeSh::Constants::TAG_EXIT_CODE, tag
      assert_equal Bytes[7], payload
    end
  end

  it "carries a payload far larger than one socket buffer write" do
    server_transport, client_transport = data_channel_transports

    with_tcp_pair do |server_socket, client_socket|
      channel = AgeSh::Server::DataChannel.new(server_transport, server_socket)
      body = "x" * 4096
      # The peer reads in a fiber so a full socket buffer cannot block the
      # writer before the record is complete.
      read = Channel(Bytes).new(1)
      spawn do
        reader = AgeSh::RecordReader.new(client_transport, client_socket)
        record = reader.next(data_channel_dst)
        read.send(record ? record[1] : Bytes.new(0))
      end

      channel.send_frame(AgeSh::Constants::TAG_DATA, body.to_slice)

      assert_equal body, String.new(read.receive)
    end
  end

  it "raises for a payload that does not fit a record" do
    server_transport, _client_transport = data_channel_transports

    with_tcp_pair do |server_socket, _client_socket|
      channel = AgeSh::Server::DataChannel.new(server_transport, server_socket)

      assert_raises(AgeSh::Error) do
        channel.send_frame(AgeSh::Constants::TAG_DATA, Bytes.new(AgeSh::Constants::MAX_PAYLOAD_SIZE + 1))
      end
    end
  end

  it "sends no rekey record and switches no key after the session end" do
    server_transport, _client_transport = data_channel_transports
    socket = SpecSocket.new
    shell_socket = SpecSocket.new
    channel = AgeSh::Server::DataChannel.new(server_transport, socket)
    switched = 0
    payload = Bytes.new(8, 0xA5_u8)

    # Before the end, the record is written and the key switched.
    channel.send_rekey(AgeSh::Constants::TAG_REKEY_REPLY, payload) { switched += 1 }
    assert_equal 1, switched
    before = socket.wire.size
    assert before > 0

    # The exit code is the server's session end: the client stops reading there.
    channel.send_exec(AgeSh::Constants::TAG_EXIT_CODE, Bytes[3])
    ended = socket.wire.size
    assert ended > before

    # After it, a rekey record is dropped and no key switched: the record
    # would trail the exit code, unread, and a record the client never reads
    # makes its close reset the connection instead of ending it cleanly.
    channel.send_rekey(AgeSh::Constants::TAG_REKEY_REPLY, payload) { switched += 1 }
    assert_equal ended, socket.wire.size
    assert_equal 1, switched

    # The shell proxy ends through the pacer's padded record: same guard.
    shell_transport, _ = data_channel_transports
    shell = AgeSh::Server::DataChannel.new(shell_transport, shell_socket)
    shell.send_padded(AgeSh::Constants::TAG_EXIT_CODE, Bytes[0])
    ended = shell_socket.wire.size
    shell.send_rekey(AgeSh::Constants::TAG_REKEY_REPLY, payload) { switched += 1 }
    assert_equal ended, shell_socket.wire.size
    assert_equal 1, switched
  ensure
    socket.try(&.close) rescue nil
    shell_socket.try(&.close) rescue nil
  end

  it "seals no record of any path after the exit code" do
    server_transport, _client_transport = data_channel_transports
    socket = SpecSocket.new
    channel = AgeSh::Server::DataChannel.new(server_transport, socket)

    channel.send_frame(AgeSh::Constants::TAG_DATA, "before".to_slice)
    before = socket.wire.size
    assert before > 0

    bulk = Bytes.new(1 + 64, 'b'.ord.to_u8)
    bulk[0] = AgeSh::Constants::TAG_DATA
    prefaced = Bytes.new(1 + 64, 'p'.ord.to_u8)
    prefaced[0] = AgeSh::Constants::TAG_STDERR

    # The exit code is the server's session end: the client's output pump
    # returns there and reads nothing more.
    channel.send_exec(AgeSh::Constants::TAG_EXIT_CODE, Bytes[3])
    ended = socket.wire.size
    assert ended > before

    # An abandoned exec output pump must not seal anything more, whatever
    # path its record takes: one the client never reads makes its close reset
    # the connection, losing the output and the status still on the way.
    channel.send_bulk(bulk)
    channel.send_prefaced(prefaced)
    channel.send_frame(AgeSh::Constants::TAG_DATA, "after".to_slice)
    channel.send_padded(AgeSh::Constants::TAG_DATA, Bytes.empty)
    channel.send_exec(AgeSh::Constants::TAG_DATA, Bytes.empty)
    channel.send_heartbeat
    assert_equal ended, socket.wire.size
  ensure
    socket.try(&.close) rescue nil
  end

  it "seals nothing after the exit code when a rekey reply waits on the lock" do
    server_transport, client_transport = data_channel_transports
    socket = SpecSocket.new
    socket.stall_next_write
    channel = AgeSh::Server::DataChannel.new(server_transport, socket)
    switched = 0

    # The exit code parks inside the lock, the way a write behind a stalled
    # peer does, and holds it until the spec lets it go.
    done = Channel(Nil).new(2)
    spawn do
      channel.send_exec(AgeSh::Constants::TAG_EXIT_CODE, Bytes[3])
    ensure
      done.send(nil) rescue nil
    end
    socket.stalled.receive

    # A rekey reply that arrives meanwhile queues behind it, urgent: when the
    # write let go, the lock hands the turn to it at once, right after the
    # record that ended the session. It must not be sealed.
    spawn do
      channel.send_rekey(AgeSh::Constants::TAG_REKEY_REPLY, Bytes.new(8, 0xA5_u8)) { switched += 1 }
    ensure
      done.send(nil) rescue nil
    end
    socket.release.send(nil)
    2.times { done.receive }

    handler = CollectingRekeyHandler.new
    socket.wire.rewind
    reader = AgeSh::RecordReader.new(client_transport, socket.wire, handler)
    tags = [] of UInt8
    while record = reader.next(data_channel_dst)
      tags << record[0]
    end
    assert_equal [AgeSh::Constants::TAG_EXIT_CODE], tags
    assert_empty handler.seen, "a rekey record trailed the exit code"
    assert_equal 0, switched, "the send key switched after the session end"
  ensure
    socket.try(&.close) rescue nil
  end
end
