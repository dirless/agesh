require "socket"
require "system/user"
require "../support/minitest_helper"

# A path that does not exist, so the host's /etc/nologin plays no part.
private def nologin_path : String
  "/nonexistent/agesh-nologin"
end

# A host key in memory, so the session spec never reads or writes ~/.age.
private def e2e_host_key : AgeSh::Server::HostKey::Key
  spec_host_key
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

# Waits (bounded) for a spec's connection fiber to finish, so the lines it
# writes as it ends are written before the spec does.
private def wait_for_fiber(done : Channel(Nil)) : Nil
  select
  when done.receive
  when timeout(10.seconds)
  end
end

# Runs the real client phases (handshake, authentication, exec setup) against a
# `Connection` serving the other end of a loopback TCP pair, and yields once the
# session is ready. `command` is the argv the server executes. `configure` runs
# once on the (client, server) socket pair before the handshake, so a spec can
# tune the sockets the session will run over.
private def with_e2e_session(
  command : Array(String)?,
  shell : String? = nil,
  rekey_gap : Time::Span = AgeSh::Rekey::SERVER_MIN_GAP,
  configure : Proc(TCPSocket, TCPSocket, Nil)? = nil,
  &block : E2ESession ->
) : Nil
  # The session's child is forked under this user's RLIMIT_NPROC, which counts
  # every thread: without room the fork fails and the spec cannot tell a
  # server fault from a full process table, so it skips like the copy specs.
  if reason = spec_fork_room_skip_reason
    raise Minitest::Skip.new("the session child #{reason}")
  end

  host_key = e2e_host_key
  username = e2e_username
  identity = spec_identity

  with_e2e_authorized_keys(identity.public_key) do |key_path|
    listener = TCPServer.new("127.0.0.1", 0)
    socket = TCPSocket.new("127.0.0.1", listener.local_address.port)
    server_socket = listener.accept
    configure.try(&.call(socket, server_socket))
    resolver = Proc(String, {String, LibC::UidT}?).new { |_uname| {key_path, LibC.getuid} }
    lookup = Proc(String, AgeSh::UserInfo?).new do |name|
      info = AgeSh::UserInfo.lookup(name)
      next info unless info && shell
      AgeSh::UserInfo.new(name, info.uid, info.gid, info.home, shell)
    end
    connection = AgeSh::Server::Connection.new(
      server_socket, AgeSh::Server::Config.new(nologin_path: nologin_path, rekey_min_gap: rekey_gap), host_key, resolver, user_lookup: lookup)

    finished = Channel(Nil).new(1)
    # The fiber also signals `done` once it is entirely finished, including
    # the log lines it writes as it ends. The helper waits for that signal
    # before the spec does: a line written after the spec ends lands in the
    # log capture of whatever test runs next.
    done = Channel(Nil).new(1)
    spawn do
      connection.run
      finished.send(nil)
    rescue ex
      AgeSh::Logger.debug("Connection spec handler error: #{ex.message}")
      finished.send(nil)
    ensure
      done.send(nil)
    end

    begin
      result = AgeSh::Handshake.client(socket, host_key.public_bytes)
      transcript = result.transcript
      AgeSh::Authentication.client(
        result.transport, socket, transcript, username, identity
      )

      setup = if command
                AgeSh::Messages.write_exec_setup(command)
              else
                AgeSh::Messages.write_session_setup("xterm", 24_u32, 80_u32, {} of String => String)
              end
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
      # The closing sockets above end the connection fiber, which logs whatever
      # it has to say as it ends; wait for it so none of that is written after
      # this spec is over.
      wait_for_fiber(done)
    end
  end
end

# Keeps sending input until the socket fails, then drops the connection while
# the send is stalled: the end of stream is queued behind data the server will
# not read, the case a plain read can never notice.
private def assert_stalled_disconnect_is_noticed(session : E2ESession) : Nil
  session.socket.sync = true
  spawn do
    chunk = Bytes.new(32 * 1024, 'x'.ord.to_u8)
    loop do
      AgeSh::Framer.write_frame(
        session.socket, session.transport.send_frame(AgeSh::Constants::TAG_DATA, chunk))
    end
  rescue IO::Error
    # The spec closed the socket under the send.
  end

  sleep 500.milliseconds
  session.socket.close

  select
  when session.finished.receive
  when timeout(8.seconds)
    raise "the connection stayed allocated after the client disconnected"
  end
end

describe "a client that disconnects while the child is not reading" do
  it "is noticed in an exec session" do
    with_e2e_session(["sleep", "30"]) do |session|
      assert_stalled_disconnect_is_noticed(session)
    end
  end

  it "is noticed in a shell session" do
    script = File.tempfile("agesh-e2e-shell") do |file|
      file.print "#!/bin/sh\nstty raw -echo\nexec sleep 30\n"
    end
    File.chmod(script.path, 0o700)
    begin
      with_e2e_session(nil, shell: script.path) do |session|
        sleep 200.milliseconds
        assert_stalled_disconnect_is_noticed(session)
      end
    ensure
      script.delete
    end
  end

  it "does not cut off a live client whose child reads late" do
    size = 8 * 1024 * 1024
    with_e2e_session(["sh", "-c", "sleep 4; wc -c"]) do |session|
      spawn do
        chunk = Bytes.new(32 * 1024)
        (size // chunk.size).times do
          AgeSh::Framer.write_frame(
            session.socket, session.transport.send_frame(AgeSh::Constants::TAG_DATA, chunk))
        end
        AgeSh::Framer.write_frame(
          session.socket,
          session.transport.send_frame(AgeSh::Constants::TAG_SESSION_END, Bytes.empty))
      end

      dst = Bytes.new(AgeSh::Constants::MAX_RECORD_SIZE)
      output = IO::Memory.new
      exit_code = nil
      while record = session.reader.next(dst)
        tag, payload = record
        output.write(payload) if tag == AgeSh::Constants::TAG_DATA
        next unless tag == AgeSh::Constants::TAG_EXIT_CODE
        exit_code = payload[0]?.try(&.to_i32)
        break
      end

      assert_equal size.to_s, output.to_s.strip
      assert_equal 0, exit_code
    end
  end
end

# Whether `pid` is still running: a zombie waiting for init does not count.
private def running?(pid : Int32) : Bool
  File.read("/proc/#{pid}/stat").rpartition(") ")[2][0] != 'Z'
rescue File::Error | IO::Error
  false
end

# Runs `script` with $1 naming a file, waits for the session to end, and yields
# the pid the script wrote there: a background process this spec started.
private def with_background_process(script : String, &block : Int32 ->) : Nil
  pid_file = File.tempname("agesh-e2e-pid")
  pid = nil
  begin
    with_e2e_session(["sh", "-c", script, "sh", pid_file]) do |session|
      dst = Bytes.new(AgeSh::Constants::MAX_RECORD_SIZE)
      while record = session.reader.next(dst)
        break if record[0] == AgeSh::Constants::TAG_EXIT_CODE
      end
      pid = File.read(pid_file).strip.to_i
    end
    pid.try { |started| block.call(started) }
  ensure
    pid.try { |started| LibC.kill(started, LibC::SIGKILL) if running?(started) }
    File.delete?(pid_file)
  end
end

describe "background processes of an exec session" do
  it "are terminated when they hold the output open after the command exits" do
    skip "needs Linux 6.9" unless AgeSh::Server::ProcessGroup.supported?

    with_background_process(%(sleep 30 & echo $! > "$1")) do |pid|
      deadline = Time.instant + 2.seconds
      while running?(pid) && Time.instant < deadline
        sleep 10.milliseconds
      end
      refute running?(pid), "the background process survived the session"
    end
  end

  it "are left alone when they detached from the output" do
    script = %(sleep 30 >/dev/null 2>&1 </dev/null & echo $! > "$1")
    with_background_process(script) do |pid|
      assert running?(pid), "a detached background process was killed"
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

# A client that stops reading while the session's output is still flowing: the
# socket buffers fill, an output pump parks inside the transport holding the
# channel lock, and the teardown must not wait on that client forever.
describe "a stalled client of an exec session" do
  it "does not pin the connection when the exit status cannot be delivered" do
    # The child backgrounds a producer that never stops and exits at once, so
    # the output keeps coming no matter what: the socket buffers fill, the
    # output pump parks on the write holding the channel lock, and the exit
    # status send has to be bounded regardless. The producer holds the pipe
    # open, so only the bounded teardown can end the session.
    with_e2e_session(
      ["sh", "-c", "yes 2>/dev/null & exit 0"],
      configure: ->(client : TCPSocket, server : TCPSocket) do
        # Tiny buffers so a stalled client fills the transport quickly: the
        # kernel doubles what it is given and stops its autotuning.
        size = 4096
        LibC.setsockopt(client.fd, LibC::SOL_SOCKET, LibC::SO_RCVBUF, pointerof(size), sizeof(Int32))
        LibC.setsockopt(server.fd, LibC::SOL_SOCKET, LibC::SO_SNDBUF, pointerof(size), sizeof(Int32))
      end,
    ) do |session|
      # The spec never reads the session's output.
      stalled_at = Time.instant
      select
      when session.finished.receive
        elapsed = Time.instant - stalled_at
        assert elapsed < 20.seconds, "the connection outlived the stalled client by #{elapsed}"
      when timeout(20.seconds)
        flunk "the connection stayed allocated while the client was not reading"
      end
    end
  end
end

# The stream ended before the marker arrived: the child exited early without
# sending it. A corrupt record or a broken socket raises something else, which
# is a failure of the data path itself and never a fork-room skip.
private class E2EStreamEnded < Exception
end

# Reads data records until the output holds `marker`.
private def read_until(session : E2ESession, marker : String) : Nil
  dst = Bytes.new(AgeSh::Constants::MAX_RECORD_SIZE)
  output = IO::Memory.new
  until output.to_s.includes?(marker)
    record = session.reader.next(dst) || raise E2EStreamEnded.new("the stream ended before #{marker}")
    output.write(record[1]) if record[0] == AgeSh::Constants::TAG_DATA
  end
end

# The status the server reports before it closes, nil when it reports none.
private def reported_status(session : E2ESession) : Int32?
  dst = Bytes.new(AgeSh::Constants::MAX_RECORD_SIZE)
  while record = session.reader.next(dst)
    return record[1][0].to_i32 if record[0] == AgeSh::Constants::TAG_EXIT_CODE
  end
  nil
end

private def with_shell_script(body : String, &block : String ->) : Nil
  script = File.tempfile("agesh-e2e-shell") do |file|
    file.print "#!/bin/sh\n#{body}\n"
  end
  File.chmod(script.path, 0o700)
  begin
    block.call(script.path)
  ensure
    script.delete
  end
end

describe "a client that disconnects during an upload" do
  it "does not give the command an end of input" do
    marker = File.tempname("agesh-e2e-eof")
    # TERM is ignored, so only the pipe could end cat before SIGKILL does.
    script = %(trap '' TERM; echo ready; cat; : > "$1")
    begin
      with_e2e_session(["sh", "-c", script, "sh", marker]) do |session|
        read_until(session, "ready")
        AgeSh::Framer.write_frame(
          session.socket, session.transport.send_frame(AgeSh::Constants::TAG_DATA, "half".to_slice))
        # The echo is positive proof that the command started and reads: a
        # script that cannot fork cat at all ends the stream with the marker
        # still absent, which the check below would pass for the wrong reason.
        begin
          read_until(session, "half")
        rescue ex
          # Only a stream that ends cleanly before the echo can be the child
          # unable to fork cat; a corrupt record or a broken socket is a
          # failure of the data path and must fail the spec even on a busy
          # machine.
          if ex.is_a?(E2EStreamEnded) && (reason = spec_fork_room_skip_reason)
            raise Minitest::Skip.new("the command could not start cat: #{reason}")
          end
          raise ex
        end
        session.socket.close

        select
        when session.finished.receive
        when timeout(8.seconds)
          flunk "the connection stayed allocated after the client disconnected"
        end
        sleep 100.milliseconds
        refute File.exists?(marker), "the command saw a complete upload"
      end
    ensure
      File.delete?(marker)
    end
  end
end

describe "the exit status of a shell session" do
  it "is reported when the shell exits" do
    with_shell_script("echo done; exit 7") do |shell|
      with_e2e_session(nil, shell: shell) do |session|
        assert_equal 7, reported_status(session)
        session.socket.close
        select
        when session.finished.receive
        when timeout(5.seconds)
          flunk "the connection stayed allocated after the shell exited"
        end
      end
    end
  end

  it "is reported after the client ends the session" do
    with_shell_script("sleep 0.3; exit 5") do |shell|
      with_e2e_session(nil, shell: shell) do |session|
        AgeSh::Framer.write_frame(
          session.socket, session.transport.send_frame(AgeSh::Constants::TAG_SESSION_END, Bytes.empty))
        assert_equal 5, reported_status(session)
      end
    end
  end

  it "is reported for a shell that had to be hung up" do
    with_shell_script("exec sleep 30") do |shell|
      with_e2e_session(nil, shell: shell) do |session|
        AgeSh::Framer.write_frame(
          session.socket, session.transport.send_frame(AgeSh::Constants::TAG_SESSION_END, Bytes.empty))
        assert_equal 129, reported_status(session)
      end
    end
  end
end

# A client policy that rekeys over and over within a second or two.
private def quick_rekeys : AgeSh::Rekey::Policy
  AgeSh::Rekey::Policy.new(interval: 60.milliseconds, bytes: UInt64::MAX, min_gap: 30.milliseconds, check: 10.milliseconds)
end

describe "rekeying over a real connection" do
  it "keeps an exec session going across exchanges and reports the exit status" do
    script = "i=0; while [ $i -lt 40 ]; do echo line$i; i=$((i+1)); sleep 0.05; done; exit 3"
    with_e2e_session(["sh", "-c", script], rekey_gap: 10.milliseconds) do |session|
      writer = AgeSh::Client::Writer.new(session.transport, session.socket)
      failures = [] of Exception
      rekey = AgeSh::Rekey::Client.new(session.transport, writer, ->(ex : Exception) { failures << ex; nil }, quick_rekeys)
      stop = Channel(Nil).new
      rekey.start(stop)
      reader = AgeSh::RecordReader.new(session.transport, session.socket, rekey)

      dst = Bytes.new(AgeSh::Constants::MAX_RECORD_SIZE)
      output = IO::Memory.new
      exit_code = nil
      begin
        while record = reader.next(dst)
          tag, payload = record
          output.write(payload) if tag == AgeSh::Constants::TAG_DATA
          next unless tag == AgeSh::Constants::TAG_EXIT_CODE
          exit_code = payload[0]?.try(&.to_i32)
          break
        end
      ensure
        stop.close
        rekey.wipe
      end

      assert_equal (0...40).map { |i| "line#{i}" }, output.to_s.lines.map(&.strip)
      assert_equal 3, exit_code
      assert rekey.exchanges >= 3, "only #{rekey.exchanges} exchanges"
      assert_empty failures

      select
      when session.finished.receive
      when timeout(10.seconds)
        flunk "the connection stayed allocated after the session ended"
      end
    end
  end

  it "keeps a shell session going across exchanges and reports the exit status" do
    script = "i=0; while [ $i -lt 30 ]; do echo line$i; i=$((i+1)); sleep 0.05; done; exit 5"
    with_shell_script(script) do |shell|
      with_e2e_session(nil, shell: shell, rekey_gap: 10.milliseconds) do |session|
        stdin_read, stdin_write = IO.pipe
        stdout = IO::Memory.new
        begin
          result = AgeSh::Client::SessionProxy.run(
            session.transport, session.socket, stdin_read, stdout, 5.seconds, quick_rekeys)

          assert_equal 5, result.status
          assert_nil result.error
          lines = stdout.to_s.gsub("\r", "").lines.map(&.strip).reject(&.empty?)
          assert_equal (0...30).map { |i| "line#{i}" }, lines
        ensure
          stdin_write.close
          stdin_read.close
        end

        select
        when session.finished.receive
        when timeout(10.seconds)
          flunk "the connection stayed allocated after the session ended"
        end
      end
    end
  end

  # The server stops reading at the session end. Anything sent after it would
  # still be unread when the server closes, and the kernel then resets the
  # connection and drops the output that is still on its way.
  it "does not lose the output of a command that outlives the client's input" do
    size = 12 * 1024 * 1024
    with_e2e_session(["sh", "-c", "sleep 0.5; head -c #{size} /dev/zero; exit 4"], rekey_gap: 10.milliseconds) do |session|
      writer = AgeSh::Client::Writer.new(session.transport, session.socket)
      rekey = AgeSh::Rekey::Client.new(session.transport, writer, ->(_ex : Exception) { nil }, quick_rekeys)
      stop = Channel(Nil).new
      writer.send_session_end
      rekey.start(stop)
      reader = AgeSh::RecordReader.new(session.transport, session.socket, rekey)

      dst = Bytes.new(AgeSh::Constants::MAX_RECORD_SIZE)
      received = 0
      exit_code = nil
      begin
        while record = reader.next(dst)
          tag, payload = record
          received += payload.size if tag == AgeSh::Constants::TAG_DATA
          # Read slowly at first, so the server closes with output still queued.
          sleep 5.milliseconds
          next unless tag == AgeSh::Constants::TAG_EXIT_CODE
          exit_code = payload[0]?.try(&.to_i32)
          break
        end
      ensure
        stop.close
        rekey.wipe
      end

      assert_equal size, received
      assert_equal 4, exit_code
    end
  end

  it "ends a session whose client asks for a second exchange too soon" do
    with_e2e_session(["sleep", "30"], rekey_gap: 5.seconds) do |session|
      writer = AgeSh::Client::Writer.new(session.transport, session.socket)
      ek = AgeSh::Crypto::PQKey.expand(Random::Secure.random_bytes(32)).public_key
      writer.send_padded(AgeSh::Constants::TAG_REKEY_REQUEST, ek)
      # A second request while the first is in flight: a protocol violation.
      writer.send_padded(AgeSh::Constants::TAG_REKEY_REQUEST, ek)

      select
      when session.finished.receive
      when timeout(10.seconds)
        flunk "the server kept a session that broke the rekey rules"
      end
    end
  end
end
