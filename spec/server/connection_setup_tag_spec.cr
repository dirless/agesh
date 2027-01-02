require "socket"
require "system/user"
require "../support/minitest_helper"

# The account the spec runs as, so the connection's own account lookup finds it.
private def setup_tag_username : String
  System::User.find_by(id: LibC.getuid.to_s).username
rescue System::User::NotFoundError
  ENV["USER"]? || "nobody"
end

# Runs `block` with the log captured, so the connection's error line can be
# checked. The level is pinned so info lines are kept.
private def setup_tag_captured_log(&) : String
  io = IO::Memory.new
  previous_io, previous_level = AgeSh::Logger.io, AgeSh::Logger.level
  AgeSh::Logger.io = io
  AgeSh::Logger.level = AgeSh::Logger::INFO
  begin
    yield
  ensure
    AgeSh::Logger.io = previous_io
    AgeSh::Logger.level = previous_level
  end
  io.to_s
end

# Authenticates a real client over a loopback TCP pair and then sends the
# session setup record under `tag`. Returns the connection's captured log once
# it has ended; raises if it never ends.
private def setup_tag_log(tag : UInt8) : String
  host_key = spec_host_key
  identity = spec_identity

  # The key file lives in its own private directory, standing in for
  # ~/.age: directly in /tmp it would make /tmp the .age directory, which
  # the sticky exemption no longer covers.
  dir = File.tempname("agesh-setup-tag")
  Dir.mkdir(dir, 0o700)
  key_path = File.join(dir, "authorized_keys")
  File.write(key_path, "#{identity.public_key}\n")
  File.chmod(key_path, 0o600)

  listener = TCPServer.new("127.0.0.1", 0)
  socket = TCPSocket.new("127.0.0.1", listener.local_address.port)
  server_socket = listener.accept
  resolver = Proc(String, {String, LibC::UidT}?).new { |_name| {key_path, LibC.getuid} }
  connection = AgeSh::Server::Connection.new(
    server_socket, AgeSh::Server::Config.new, host_key, resolver,
    error_log: AgeSh::Server::LogThrottle.new)
  done = Channel(Nil).new(1)

  begin
    log = setup_tag_captured_log do
      spawn do
        connection.run
      ensure
        done.send(nil)
      end

      result = AgeSh::Handshake.client(socket, host_key.public_bytes)
      AgeSh::Authentication.client(
        result.transport, socket, result.transcript, setup_tag_username, identity)

      setup = AgeSh::Messages.write_session_setup("xterm", 24_u32, 80_u32, {} of String => String)
      AgeSh::Framer.write_frame(socket, result.transport.send_frame(tag, setup))

      select
      when done.receive
      when timeout(10.seconds)
        raise "the connection never ended after a setup record tagged 0x#{tag.to_s(16)}"
      end
    end
  ensure
    socket.close rescue nil
    server_socket.close rescue nil
    listener.close rescue nil
    File.delete(key_path) rescue nil
    Dir.delete(dir) rescue nil
  end
  log
end

describe "the server's session setup read" do
  it "refuses a setup record sealed under a wrong tag" do
    [
      AgeSh::Constants::TAG_SESSION_END,
      AgeSh::Constants::TAG_EXIT_CODE,
      AgeSh::Constants::TAG_REKEY_REQUEST,
      0x7f_u8,
    ].each do |tag|
      assert_includes setup_tag_log(tag), "unexpected record tag"
    end
  end
end
