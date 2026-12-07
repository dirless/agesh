require "socket"
require "system/user"
require "../support/minitest_helper"

# A host key in memory, so the session spec never reads or writes ~/.age.
private def e2e_host_key : AgeSh::Server::HostKey::Key
  keypair = Age.keygen
  _, public_bytes = Age::Bech32.decode(keypair.public_key.value)
  _, secret_bytes = Age::Bech32.decode(keypair.secret_key.value.downcase)
  AgeSh::Server::HostKey::Key.new(keypair.public_key.value, public_bytes, secret_bytes)
end

# The account the spec runs as: the session is spawned for it, so its ids match
# and the privilege drop is the ordinary unprivileged one.
private def e2e_username : String
  System::User.find_by(id: LibC.getuid.to_s).username
rescue System::User::NotFoundError
  ENV["USER"]? || "nobody"
end

# An authorized_keys file in its own private directory, standing in for
# ~/.age/authorized_keys without touching a real home directory.
private def with_e2e_authorized_keys(key : String, &block : String ->) : Nil
  dir = File.tempname("agesh-e2e-age")
  Dir.mkdir_p(dir, 0o700)
  path = File.join(dir, "authorized_keys")
  File.write(path, "#{key}\n")
  File.chmod(path, 0o600)
  begin
    block.call(path)
  ensure
    File.delete(path) rescue nil
    Dir.delete(dir) rescue nil
  end
end

# One live session: the client half of a TCP pair, its transport, a reader over
# the data channel, and the channel the server half signals when it returns.
private record E2ESession,
  socket : TCPSocket,
  transport : AgeSh::Transport::Session,
  reader : AgeSh::RecordReader,
  finished : Channel(Nil)

# Runs the real client phases (handshake, authentication, exec setup) against a
# `Connection` serving the other end of a loopback TCP pair, and yields once the
# session is ready. `command` is the argv the server executes.
private def with_e2e_session(command : Array(String), &block : E2ESession ->) : Nil
  host_key = e2e_host_key
  username = e2e_username
  keypair = Age.keygen
  _, secret_bytes = Age::Bech32.decode(keypair.secret_key.value.downcase)
  _, public_bytes = Age::Bech32.decode(keypair.public_key.value)

  with_e2e_authorized_keys(keypair.public_key.value) do |key_path|
    listener = TCPServer.new("127.0.0.1", 0)
    socket = TCPSocket.new("127.0.0.1", listener.local_address.port)
    server_socket = listener.accept
    resolver = Proc(String, {String, LibC::UidT}?).new { |_uname| {key_path, LibC.getuid} }
    connection = AgeSh::Server::Connection.new(
      server_socket, AgeSh::Server::Config.new, host_key, resolver)

    finished = Channel(Nil).new(1)
    spawn do
      connection.run
      finished.send(nil)
    rescue ex
      AgeSh::Logger.debug("Connection spec handler error: #{ex.message}")
      finished.send(nil)
    end

    begin
      result = AgeSh::Handshake.client(socket, host_key.public_bytes)
      transcript = AgeSh::Crypto::Transcript.digest(
        result.client_pub, result.server_pub, result.host_pub, result.nonce
      )
      AgeSh::Authentication.client(
        result.transport, socket, transcript, username,
        keypair.public_key.value, secret_bytes, public_bytes
      )

      setup = AgeSh::Messages.write_exec_setup(command)
      AgeSh::Framer.write_frame(socket, result.transport.send_frame(AgeSh::Constants::TAG_DATA, setup))

      reader = AgeSh::RecordReader.new(result.transport, socket)
      record = reader.next(Bytes.new(AgeSh::Constants::MAX_RECORD_SIZE))
      raise "expected a session ready" unless record
      _tag, payload = record
      ready, message = AgeSh::Messages.read_session_ready(payload)
      raise "the session was refused: #{message}" unless ready

      block.call(E2ESession.new(socket, result.transport, reader, finished))
    ensure
      socket.close rescue nil
      server_socket.close rescue nil
      listener.close rescue nil
    end
  end
end

describe "exec session over a real TCP connection" do
  it "reports the exit status when the client ends the session itself" do
    with_e2e_session(["false"]) do |session|
      AgeSh::Framer.write_frame(
        session.socket,
        session.transport.send_frame(AgeSh::Constants::TAG_SESSION_END, Bytes.empty)
      )

      dst = Bytes.new(AgeSh::Constants::MAX_RECORD_SIZE)
      exit_code = nil
      while record = session.reader.next(dst)
        tag, payload = record
        next unless tag == AgeSh::Constants::TAG_EXIT_CODE
        exit_code = payload[0]?.try(&.to_i32)
        break
      end

      assert_equal 1, exit_code, "false must report exit status 1"

      select
      when session.finished.receive
      when timeout(5.seconds)
        flunk "the connection stayed allocated after the session ended"
      end
    end
  end

  it "tears the session down when the client disappears without ending it" do
    with_e2e_session(["sleep", "30"]) do |session|
      # Leaves without a TAG_SESSION_END: the socket simply goes away, which is
      # the disconnect the teardown used to wait out forever.
      left_at = Time.instant
      session.socket.close

      select
      when session.finished.receive
        elapsed = Time.instant - left_at
        assert elapsed < 5.seconds, "teardown took #{elapsed}"
      when timeout(5.seconds)
        flunk "the connection stayed allocated after the client disconnected"
      end
    end
  end
end
