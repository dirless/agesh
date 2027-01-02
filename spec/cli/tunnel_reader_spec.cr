require "../support/minitest_helper"
require "../../src/cli/copy.cr"

# A client/server transport pair. The server side is the one that sends, so a
# TunnelReader decrypts with the client session.
private def tunnel_transport_pair
  key = Random::Secure.random_bytes(32)
  {AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Client),
   AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Server)}
end

private def tunnel_reader_dst
  Bytes.new(AgeSh::Constants::MAX_RECORD_SIZE)
end

# The wire bytes of one framed record, rewound and ready to be read.
private def tunnel_frame(server : AgeSh::Transport::Session, tag : UInt8, payload : Bytes) : Bytes
  io = IO::Memory.new
  AgeSh::Framer.write_frame(io, server.send_frame(tag, payload))
  io.to_slice
end

describe AgeSh::CopyCLI::TunnelReader do
  it "reports no exit code at all when the stream ends without one" do
    client, _server = tunnel_transport_pair
    reader = AgeSh::CopyCLI::TunnelReader.new(client, IO::Memory.new)

    assert_nil reader.next_payload(tunnel_reader_dst)
    assert_nil reader.exit_code
    refute reader.exit_code_reported?
  end

  it "tells a reported status of 255 apart from no status at all" do
    # A remote command that legitimately exits 255 must not be mistaken for
    # "no status received" (issue #168).
    client, server = tunnel_transport_pair
    io = IO::Memory.new
    AgeSh::Framer.write_frame(io, server.send_frame(AgeSh::Constants::TAG_EXIT_CODE, Bytes[255]))
    io.rewind

    reader = AgeSh::CopyCLI::TunnelReader.new(client, io)
    assert_nil reader.next_payload(tunnel_reader_dst)

    assert_equal 255, reader.exit_code
    assert reader.exit_code_reported?
  end

  it "reports success only when the server says the command succeeded" do
    client, server = tunnel_transport_pair
    io = IO::Memory.new
    AgeSh::Framer.write_frame(io, server.send_frame(AgeSh::Constants::TAG_EXIT_CODE, Bytes[0]))
    io.rewind

    reader = AgeSh::CopyCLI::TunnelReader.new(client, io)
    assert_nil reader.next_payload(tunnel_reader_dst)

    assert_equal 0, reader.exit_code
    assert reader.exit_code_reported?
  end

  it "raises on an empty exit code record" do
    client, server = tunnel_transport_pair
    io = IO::Memory.new
    AgeSh::Framer.write_frame(io, server.send_frame(AgeSh::Constants::TAG_EXIT_CODE, Bytes.new(0)))
    io.rewind

    reader = AgeSh::CopyCLI::TunnelReader.new(client, io)
    error = assert_raises(AgeSh::Error) { reader.next_payload(tunnel_reader_dst) }

    assert_includes error.message.to_s, "Exit code record is empty"
  end

  it "hands out a data payload and then ends cleanly at EOF" do
    client, server = tunnel_transport_pair
    wire = tunnel_frame(server, AgeSh::Constants::TAG_DATA, "payload".to_slice)

    reader = AgeSh::CopyCLI::TunnelReader.new(client, IO::Memory.new(wire))
    dst = tunnel_reader_dst
    payload = reader.next_payload(dst) || raise "expected a payload"

    assert_equal "payload", String.new(payload)
    assert_nil reader.next_payload(dst)
    refute reader.exit_code_reported?
  end

  it "takes the exit code from a TAG_EXIT_CODE record and ends the stream" do
    client, server = tunnel_transport_pair
    io = IO::Memory.new
    AgeSh::Framer.write_frame(io, server.send_frame(AgeSh::Constants::TAG_EXIT_CODE, Bytes[7]))
    AgeSh::Framer.write_frame(io, server.send_frame(AgeSh::Constants::TAG_DATA, "unread".to_slice))
    io.rewind

    reader = AgeSh::CopyCLI::TunnelReader.new(client, io)

    assert_nil reader.next_payload(tunnel_reader_dst)
    assert_equal 7, reader.exit_code
    assert_nil reader.next_payload(tunnel_reader_dst)
  end

  it "raises when the frame header is truncated" do
    client, server = tunnel_transport_pair
    wire = tunnel_frame(server, AgeSh::Constants::TAG_DATA, "payload".to_slice)

    reader = AgeSh::CopyCLI::TunnelReader.new(client, IO::Memory.new(wire[0, 2]))
    error = assert_raises(AgeSh::Error) { reader.next_payload(tunnel_reader_dst) }

    assert_includes error.message.to_s, "Truncated frame header"
  end

  it "raises when a record stops short of its declared length" do
    client, server = tunnel_transport_pair
    wire = tunnel_frame(server, AgeSh::Constants::TAG_DATA, "payload".to_slice)

    reader = AgeSh::CopyCLI::TunnelReader.new(client, IO::Memory.new(wire[0, wire.size - 1]))
    error = assert_raises(AgeSh::Error) { reader.next_payload(tunnel_reader_dst) }

    assert_includes error.message.to_s, "Truncated frame"
  end

  it "raises on a zero length record" do
    client, _server = tunnel_transport_pair
    header = Bytes.new(AgeSh::Framer::FRAME_HEADER_SIZE)

    reader = AgeSh::CopyCLI::TunnelReader.new(client, IO::Memory.new(header))
    error = assert_raises(AgeSh::Error) { reader.next_payload(tunnel_reader_dst) }

    assert_includes error.message.to_s, "Invalid frame length"
  end

  it "raises on an oversize record length" do
    client, _server = tunnel_transport_pair
    header = Bytes.new(AgeSh::Framer::FRAME_HEADER_SIZE)
    IO::ByteFormat::BigEndian.encode((AgeSh::Constants::MAX_RECORD_SIZE + 1).to_u32, header)

    reader = AgeSh::CopyCLI::TunnelReader.new(client, IO::Memory.new(header))
    error = assert_raises(AgeSh::Error) { reader.next_payload(tunnel_reader_dst) }

    assert_includes error.message.to_s, "Frame too large"
  end

  it "unwraps padded records and skips chaff" do
    client, server = tunnel_transport_pair
    io = IO::Memory.new
    AgeSh::Framer.write_frame(io, server.send_padded(AgeSh::Constants::TAG_CHAFF, Bytes.empty, AgeSh::Constants::EXEC_PAD_BUCKETS))
    AgeSh::Framer.write_frame(io, server.send_padded(AgeSh::Constants::TAG_DATA, Bytes.new(9000, 65_u8), AgeSh::Constants::EXEC_PAD_BUCKETS))
    AgeSh::Framer.write_frame(io, server.send_padded(AgeSh::Constants::TAG_EXIT_CODE, Bytes[3], AgeSh::Constants::EXEC_PAD_BUCKETS))
    io.rewind

    reader = AgeSh::CopyCLI::TunnelReader.new(client, io)
    dst = tunnel_reader_dst
    payload = reader.next_payload(dst) || raise "expected a payload"

    assert_equal Bytes.new(9000, 65_u8), payload
    assert_nil reader.next_payload(dst)
    assert_equal 3, reader.exit_code
  end

  it "raises when a padded record is cut short" do
    client, server = tunnel_transport_pair
    io = IO::Memory.new
    AgeSh::Framer.write_frame(io, server.send_padded(AgeSh::Constants::TAG_DATA, "x".to_slice, AgeSh::Constants::EXEC_PAD_BUCKETS))
    wire = io.to_slice

    reader = AgeSh::CopyCLI::TunnelReader.new(client, IO::Memory.new(wire[0, wire.size - 5]))
    assert_raises(AgeSh::Error) { reader.next_payload(tunnel_reader_dst) }
  end

  it "escapes the far end's stderr records in a direct copy" do
    client, server = tunnel_transport_pair
    io = IO::Memory.new
    AgeSh::Framer.write_frame(io, server.send_frame(AgeSh::Constants::TAG_STDERR, "\e[2Jdone".to_slice))
    AgeSh::Framer.write_frame(io, server.send_frame(AgeSh::Constants::TAG_EXIT_CODE, Bytes[0]))
    io.rewind

    sink = IO::Memory.new
    reader = AgeSh::CopyCLI::TunnelReader.new(client, io, escape_stderr: true, stderr: sink)

    assert_nil reader.next_payload(tunnel_reader_dst)

    assert_equal 0, reader.exit_code
    text = sink.to_s
    refute text.to_slice.includes?(0x1b_u8), "the escape byte reached the output raw: #{text.inspect}"
    assert_includes text, "?"
  end

  it "proxies the remote command's stderr as it is in an explicit tunnel" do
    client, server = tunnel_transport_pair
    io = IO::Memory.new
    AgeSh::Framer.write_frame(io, server.send_frame(AgeSh::Constants::TAG_STDERR, "\e[2Jdone".to_slice))
    AgeSh::Framer.write_frame(io, server.send_frame(AgeSh::Constants::TAG_EXIT_CODE, Bytes[0]))
    io.rewind

    sink = IO::Memory.new
    reader = AgeSh::CopyCLI::TunnelReader.new(client, io, stderr: sink)

    assert_nil reader.next_payload(tunnel_reader_dst)

    assert_equal "\e[2Jdone", sink.to_s
  end
end

describe "tunnel mode detection" do
  it "marks the rsync --rsh invocation as auto-detected" do
    head, remote = AgeSh::CopyCLI.split_remote_command(["-l", "bob", "host", "rsync", "--server", "."])
    invocation = AgeSh::CopyCLI.tunnel_invocation(head, remote)

    assert invocation.try(&.auto)
  end

  it "keeps an explicit -- tunnel out of the escaping path" do
    head, remote = AgeSh::CopyCLI.split_remote_command(["-l", "bob", "host", "--", "uptime"])
    invocation = AgeSh::CopyCLI.tunnel_invocation(head, remote)

    refute invocation.try(&.auto)
  end
end
