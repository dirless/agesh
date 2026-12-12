require "socket"
require "system/user"
require "../support/minitest_helper"

# A path that does not exist, so the host's /etc/nologin plays no part.
private NO_NOLOGIN = "/nonexistent/agesh-nologin"

private def with_nologin(&)
  path = File.tempname("agesh-nologin")
  File.write(path, "down for maintenance\n")
  begin
    yield path
  ensure
    File.delete(path) rescue nil
  end
end

private def policy_user(uid : Int32) : AgeSh::UserInfo
  AgeSh::UserInfo.new("agesh-no-such-user", LibC::UidT.new(uid), LibC::GidT.new(uid), "/", "/bin/sh")
end

private def refusal_host_key : AgeSh::Server::HostKey::Key
  keypair = Age.keygen
  _, public_bytes = Age::Bech32.decode(keypair.public_key.value)
  _, secret_bytes = Age::Bech32.decode(keypair.secret_key.value.downcase)
  AgeSh::Server::HostKey::Key.new(keypair.public_key.value, public_bytes, secret_bytes)
end

# Authenticates against a `Connection` whose account has `shell` as its login
# shell, sends `setup`, and returns the server's session ready answer. The ids
# are the spec's own, so a session the server wrongly accepts really starts.
private def session_answer(shell : String?, setup : Bytes, uid : LibC::UidT = LibC.getuid,
                           nologin_path : String = NO_NOLOGIN) : {Bool, String}
  host_key = refusal_host_key
  username = System::User.find_by(id: LibC.getuid.to_s).username
  keypair = Age.keygen
  _, secret_bytes = Age::Bech32.decode(keypair.secret_key.value.downcase)
  _, public_bytes = Age::Bech32.decode(keypair.public_key.value)

  key_path = File.tempname("agesh-refusal-keys")
  File.write(key_path, "#{keypair.public_key.value}\n", perm: 0o600)
  listener = TCPServer.new("127.0.0.1", 0)
  socket = TCPSocket.new("127.0.0.1", listener.local_address.port)
  server_socket = listener.accept
  begin
    resolver = Proc(String, {String, LibC::UidT}?).new { |_name| {key_path, LibC.getuid} }
    lookup = Proc(String, AgeSh::UserInfo?).new do |name|
      AgeSh::UserInfo.new(name, uid, LibC.getgid, "/", shell)
    end
    connection = AgeSh::Server::Connection.new(
      server_socket, AgeSh::Server::Config.new(nologin_path: nologin_path), host_key, resolver, user_lookup: lookup)
    finished = Channel(Nil).new(1)
    spawn do
      connection.run
      finished.send(nil)
    end

    result = AgeSh::Handshake.client(socket, host_key.public_bytes)
    transcript = AgeSh::Crypto::Transcript.digest(
      result.client_pub, result.server_pub, result.host_pub, result.nonce
    )
    AgeSh::Authentication.client(
      result.transport, socket, transcript, username,
      keypair.public_key.value, secret_bytes, public_bytes
    )
    AgeSh::Framer.write_frame(socket, result.transport.send_frame(AgeSh::Constants::TAG_DATA, setup))
    record = AgeSh::RecordReader.new(result.transport, socket)
      .next(Bytes.new(AgeSh::Constants::MAX_RECORD_SIZE))
    raise "expected a session ready" unless record
    answer = AgeSh::Messages.read_session_ready(record[1])

    socket.close
    select
    when finished.receive
    when timeout(10.seconds)
      raise "the connection did not end"
    end
    answer
  ensure
    socket.close rescue nil
    server_socket.close rescue nil
    listener.close rescue nil
    File.delete(key_path) rescue nil
  end
end

# Yields a symlink called `name`, in a directory of its own, leading to `target`.
private def with_shell_link(name : String, target : String, &)
  dir = File.tempname("agesh-shells")
  Dir.mkdir(dir, 0o700)
  path = File.join(dir, name)
  begin
    File.symlink(target, path)
    yield path
  ensure
    File.delete(path) rescue nil
    Dir.delete(dir) rescue nil
  end
end

private def exec_setup : Bytes
  AgeSh::Messages.write_exec_setup(["true"])
end

private def shell_setup : Bytes
  AgeSh::Messages.write_session_setup("xterm", 24_u32, 80_u32, {} of String => String)
end

describe "sessions for an account that may not log in" do
  it "refuses a command for a nologin shell" do
    ready, message = session_answer("/usr/sbin/nologin", exec_setup)
    refute ready, "a command ran for a nologin account"
    assert_includes message, "does not permit"
  end

  it "refuses a command for a false shell at any path" do
    ready, _ = session_answer("/opt/custom/bin/false", exec_setup)
    refute ready, "a command ran for a false-shell account"
  end

  it "refuses an interactive shell for a nologin shell" do
    ready, message = session_answer("/sbin/nologin", shell_setup)
    refute ready, "a shell session started for a nologin account"
    assert_includes message, "does not permit"
  end

  it "runs a command for an ordinary shell, listed in /etc/shells or not" do
    with_shell_link("fish", "/bin/sh") do |shell|
      ready, message = session_answer(shell, exec_setup)
      assert ready, message
    end
  end

  it "runs a command for an empty shell field, which means /bin/sh" do
    ready, message = session_answer(nil, exec_setup)
    assert ready, message
  end
end

describe "command sessions for a restricted shell" do
  it "refuses a command for rbash, although it is a link to an ordinary shell" do
    with_shell_link("rbash", "/bin/sh") do |shell|
      ready, message = session_answer(shell, exec_setup)
      refute ready, "a command ran for an rbash account"
      assert_includes message, "not known to be unrestricted"
    end
  end

  it "refuses a command for git-shell" do
    ready, _ = session_answer("/usr/bin/git-shell", exec_setup)
    refute ready, "a command ran for a git-shell account"
  end

  it "still starts an interactive session for a restricted shell" do
    with_shell_link("rbash", "/bin/sh") do |shell|
      ready, message = session_answer(shell, shell_setup)
      assert ready, message
    end
  end
end

describe "sessions while the nologin file exists" do
  it "refuses a command and a shell for a non-root account" do
    with_nologin do |path|
      {exec_setup, shell_setup}.each do |setup|
        ready, message = session_answer("/bin/sh", setup, uid: LibC::UidT.new(1000), nologin_path: path)
        refute ready, "a session started despite the nologin file"
        assert_equal AgeSh::Server::AccountPolicy::NOLOGIN_REFUSAL, message
      end
    end
  end
end

describe AgeSh::Server::AccountPolicy do
  describe ".refusal with a nologin file" do
    it "refuses non-root accounts only, and only while the file exists" do
      with_nologin do |path|
        assert_equal AgeSh::Server::AccountPolicy::NOLOGIN_REFUSAL,
          AgeSh::Server::AccountPolicy.refusal(policy_user(1000), nologin_path: path)
        assert_nil AgeSh::Server::AccountPolicy.refusal(policy_user(0), nologin_path: path)
      end
      assert_nil AgeSh::Server::AccountPolicy.refusal(policy_user(1000), nologin_path: NO_NOLOGIN)
    end
  end

  describe ".unrestricted_shell?" do
    it "accepts the standard shell this system has" do
      assert AgeSh::Server::AccountPolicy.unrestricted_shell?("/bin/sh")
    end

    it "accepts each listed name" do
      %w[sh ash bash dash zsh ksh ksh93 mksh fish csh tcsh].each do |name|
        with_shell_link(name, "/bin/sh") do |shell|
          assert AgeSh::Server::AccountPolicy.unrestricted_shell?(shell), name
        end
      end
    end

    it "refuses restricted and menu shells whatever they link to" do
      %w[rbash rksh rzsh git-shell menu scponly rssh].each do |name|
        with_shell_link(name, "/bin/sh") do |shell|
          refute AgeSh::Server::AccountPolicy.unrestricted_shell?(shell), name
        end
      end
    end

    it "refuses a standard name that links to another program" do
      with_shell_link("menu", "/bin/sh") do |menu|
        # A regular file under an unlisted name, then a `bash` leading to it.
        File.delete(menu)
        File.write(menu, "#!/bin/sh\n")
        with_shell_link("bash", menu) do |shell|
          refute AgeSh::Server::AccountPolicy.unrestricted_shell?(shell)
        end
      end
    end

    it "accepts busybox only as the target of sh or ash" do
      with_shell_link("busybox", "/bin/sh") do |busybox|
        File.delete(busybox)
        File.write(busybox, "")
        with_shell_link("ash", busybox) do |shell|
          assert AgeSh::Server::AccountPolicy.unrestricted_shell?(shell)
        end
        with_shell_link("bash", busybox) do |shell|
          refute AgeSh::Server::AccountPolicy.unrestricted_shell?(shell)
        end
        refute AgeSh::Server::AccountPolicy.unrestricted_shell?(busybox)
      end
    end

    it "refuses a path that is missing or not absolute" do
      refute AgeSh::Server::AccountPolicy.unrestricted_shell?("/nonexistent/bash")
      refute AgeSh::Server::AccountPolicy.unrestricted_shell?("bash")
    end
  end

  describe ".expired?" do
    it "expires an account from its expiry day on" do
      refute AgeSh::Server::AccountPolicy.expired?(20_000, 19_999)
      assert AgeSh::Server::AccountPolicy.expired?(20_000, 20_000)
      assert AgeSh::Server::AccountPolicy.expired?(20_000, 20_001)
      assert AgeSh::Server::AccountPolicy.expired?(0, 20_000)
    end

    it "never expires an account without an expiry day" do
      refute AgeSh::Server::AccountPolicy.expired?(-1, 20_000)
    end
  end
end
