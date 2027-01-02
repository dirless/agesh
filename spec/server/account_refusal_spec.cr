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
  spec_host_key
end

# Authenticates against a `Connection` whose account has `shell` as its login
# shell, sends `setup`, and returns the server's session ready answer. The ids
# are the spec's own, so a session the server wrongly accepts really starts.
private def session_answer(shell : String?, setup : Bytes, uid : LibC::UidT = LibC.getuid,
                           nologin_path : String = NO_NOLOGIN,
                           access : AgeSh::Server::AccessPolicy = AgeSh::Server::AccessPolicy.new) : {Bool, String}
  host_key = refusal_host_key
  username = System::User.find_by(id: LibC.getuid.to_s).username
  identity = spec_identity

  # The key file lives in its own private directory, standing in for
  # ~/.age: directly in /tmp it would make /tmp the .age directory, which
  # the sticky exemption no longer covers.
  key_dir = File.tempname("agesh-refusal-keys")
  Dir.mkdir(key_dir, 0o700)
  key_path = File.join(key_dir, "authorized_keys")
  File.write(key_path, "#{identity.public_key}\n", perm: 0o600)
  listener = TCPServer.new("127.0.0.1", 0)
  socket = TCPSocket.new("127.0.0.1", listener.local_address.port)
  server_socket = listener.accept
  begin
    resolver = Proc(String, {String, LibC::UidT}?).new { |_name| {key_path, LibC.getuid} }
    lookup = Proc(String, AgeSh::UserInfo?).new do |name|
      AgeSh::UserInfo.new(name, uid, LibC.getgid, "/", shell)
    end
    connection = AgeSh::Server::Connection.new(
      server_socket, AgeSh::Server::Config.new(nologin_path: nologin_path, access: access), host_key, resolver, user_lookup: lookup)
    finished = Channel(Nil).new(1)
    spawn do
      connection.run
      finished.send(nil)
    end

    result = AgeSh::Handshake.client(socket, host_key.public_bytes)
    transcript = result.transcript
    AgeSh::Authentication.client(
      result.transport, socket, transcript, username, identity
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
    Dir.delete(key_dir) rescue nil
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

# The refusal writes in `Connection#run` are rescued locally, so the forensic
# line goes out even when the peer is gone before the refusal reaches it.
# These specs authenticate, shut the server's write side off, then send
# `setup`: the refusal write fails with EPIPE whichever way the fibers
# interleave, and the server's log is captured and returned. Fresh throttles
# keep the lines of one spec from being swallowed by another's.
private def refusal_log_when_peer_gone(setup : Bytes,
                                       shell : String? = "/bin/sh",
                                       access : AgeSh::Server::AccessPolicy = AgeSh::Server::AccessPolicy.new) : IO::Memory
  host_key = refusal_host_key
  username = System::User.find_by(id: LibC.getuid.to_s).username
  identity = spec_identity

  key_dir = File.tempname("agesh-refusal-keys")
  Dir.mkdir(key_dir, 0o700)
  key_path = File.join(key_dir, "authorized_keys")
  File.write(key_path, "#{identity.public_key}\n", perm: 0o600)
  listener = TCPServer.new("127.0.0.1", 0)
  socket = TCPSocket.new("127.0.0.1", listener.local_address.port)
  server_socket = listener.accept
  log = IO::Memory.new
  previous_io, previous_level = AgeSh::Logger.io, AgeSh::Logger.level
  begin
    resolver = Proc(String, {String, LibC::UidT}?).new { |_name| {key_path, LibC.getuid} }
    lookup = Proc(String, AgeSh::UserInfo?).new do |name|
      AgeSh::UserInfo.new(name, LibC.getuid, LibC.getgid, "/", shell)
    end
    connection = AgeSh::Server::Connection.new(
      server_socket,
      AgeSh::Server::Config.new(nologin_path: NO_NOLOGIN, access: access),
      host_key, resolver, user_lookup: lookup,
      error_log: AgeSh::Server::LogThrottle.new(60.seconds),
      attempt_log: AgeSh::Server::LogThrottle.new(60.seconds))
    finished = Channel(Nil).new(1)
    spawn do
      connection.run
      finished.send(nil)
    end

    AgeSh::Logger.io = log
    AgeSh::Logger.level = AgeSh::Logger::INFO
    result = AgeSh::Handshake.client(socket, host_key.public_bytes)
    transcript = result.transcript
    AgeSh::Authentication.client(
      result.transport, socket, transcript, username, identity
    )
    # The server's write side goes off before the setup is sent, so the
    # refusal write fails with EPIPE whichever way the fibers interleave.
    LibC.shutdown(server_socket.fd, LibC::SHUT_WR)
    AgeSh::Framer.write_frame(socket, result.transport.send_frame(AgeSh::Constants::TAG_DATA, setup))
    select
    when finished.receive
    when timeout(10.seconds)
      raise "the connection did not end"
    end
    log
  ensure
    AgeSh::Logger.io = previous_io
    AgeSh::Logger.level = previous_level
    socket.close rescue nil
    server_socket.close rescue nil
    listener.close rescue nil
    File.delete(key_path) rescue nil
    Dir.delete(key_dir) rescue nil
  end
end

describe "refusal lines when the peer is gone before the refusal is sent" do
  it "logs the access denial" do
    username = System::User.find_by(id: LibC.getuid.to_s).username
    log = refusal_log_when_peer_gone(shell_setup, access: AgeSh::Server::AccessPolicy.new(deny_users: [username]))
    assert_includes log.to_s, "Session rejected"
    assert_includes log.to_s, "DenyUsers"
  end

  it "logs the account refusal" do
    log = refusal_log_when_peer_gone(exec_setup, shell: "/usr/sbin/nologin")
    assert_includes log.to_s, "Session rejected"
    assert_includes log.to_s, "shell=/usr/sbin/nologin"
  end

  it "logs the malformed exec setup" do
    log = refusal_log_when_peer_gone(Bytes[AgeSh::Constants::MSG_EXEC_SETUP])
    assert_includes log.to_s, "Exec rejected: malformed setup"
  end
end

private def exec_setup : Bytes
  AgeSh::Messages.write_exec_setup(["true"])
end

private def shell_setup : Bytes
  AgeSh::Messages.write_session_setup("xterm", 24_u32, 80_u32, {} of String => String)
end

# Captures the log at INFO, so the warn and error refusal lines are counted.
private def with_refusal_log_captured(& : IO::Memory ->) : Nil
  io = IO::Memory.new
  previous_io, previous_level = AgeSh::Logger.io, AgeSh::Logger.level
  AgeSh::Logger.io = io
  AgeSh::Logger.level = AgeSh::Logger::INFO
  begin
    yield io
  ensure
    AgeSh::Logger.io = previous_io
    AgeSh::Logger.level = previous_level
  end
end

# The shadow helper's answer for a locked account with no expiry: the expiry
# as an Int64 (-1, unset) and the lock flag last, nine bytes in all.
private def locked_shadow_entry : Bytes
  Bytes.new(8) { 0xFF_u8 } + Bytes[1_u8]
end

# A `Blocking::Pool` stand-in that answers every lookup with a fixed outcome,
# so the nologin check can be driven without a real stat: present, absent, a
# stat that failed, or a lookup that never finished.
private class StubOutcomePool < AgeSh::Server::Blocking::Pool
  @outcome : AgeSh::Server::Blocking::Outcome

  def initialize(@outcome)
    super(1, 1.second, 1)
  end

  def call(key : String, work : LibBlocking::Work, input : Bytes = Bytes.empty,
           arg : Int64 = 0_i64, arg2 : Int64 = 0_i64,
           closed : Proc(Bool) = AgeSh::Server::Blocking::NEVER_CLOSED,
           timeout : Time::Span = 1.second, local : Bool = false,
           subject : String? = nil) : AgeSh::Server::Blocking::Outcome
    @outcome
  end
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

describe "sessions with --no-locked-logins" do
  # The spec is not root, or has no shadow entry for this name: either way the
  # entry cannot be read, and the option must then refuse, not allow.
  it "refuses a session whose shadow entry cannot be read, with the generic policy refusal" do
    access = AgeSh::Server::AccessPolicy.new(permit_locked: false)
    {exec_setup, shell_setup}.each do |setup|
      ready, message = session_answer("/bin/sh", setup, access: access)
      refute ready, "a session started although the lock could not be checked"
      assert_equal AgeSh::Server::AccessPolicy::REFUSAL, message
    end
  end
end

describe AgeSh::Server::AccountPolicy do
  describe ".locked?" do
    it "is true only for a field that starts with !" do
      assert AgeSh::Server::AccountPolicy.locked?("!".to_slice)
      assert AgeSh::Server::AccountPolicy.locked?("!$6$salt$hash".to_slice)
      assert AgeSh::Server::AccountPolicy.locked?("!!".to_slice)
      refute AgeSh::Server::AccountPolicy.locked?("*".to_slice)
      refute AgeSh::Server::AccountPolicy.locked?("$6$salt$hash".to_slice)
      refute AgeSh::Server::AccountPolicy.locked?("x!".to_slice)
      refute AgeSh::Server::AccountPolicy.locked?(Bytes.empty)
    end
  end

  describe ".shadow_decision" do
    it "refuses a locked account only when the option is on" do
      refusal, reason = AgeSh::Server::AccountPolicy.shadow_decision("!x".to_slice, -1, 100, false)
      assert_equal AgeSh::Server::AccessPolicy::REFUSAL, refusal
      refute_nil reason
      assert_equal({nil, nil}, AgeSh::Server::AccountPolicy.shadow_decision("!x".to_slice, -1, 100, true))
    end

    it "allows an unlocked account and a lone * when the option is on" do
      assert_equal({nil, nil}, AgeSh::Server::AccountPolicy.shadow_decision("$6$h".to_slice, -1, 100, false))
      assert_equal({nil, nil}, AgeSh::Server::AccountPolicy.shadow_decision("*".to_slice, -1, 100, false))
    end

    it "still refuses an expired account" do
      refusal, _ = AgeSh::Server::AccountPolicy.shadow_decision("$6$h".to_slice, 50, 100, false)
      assert_equal AgeSh::Server::AccountPolicy::EXPIRY_REFUSAL, refusal
    end
  end

  {% if flag?(:linux) %}
    # A pool that answers every lookup with a fixed status, so the shadow
    # decision can be driven without reading the real /etc/shadow.
    private class StubShadowPool < AgeSh::Server::Blocking::Pool
      @status : Int32

      def initialize(@status : Int32)
        super(1, 1.second, 1)
      end

      def call(key : String, work : LibBlocking::Work, input : Bytes = Bytes.empty,
               arg : Int64 = 0_i64, arg2 : Int64 = 0_i64,
               closed : Proc(Bool) = AgeSh::Server::Blocking::NEVER_CLOSED,
               timeout : Time::Span = 1.second, local : Bool = false,
               subject : String? = nil) : AgeSh::Server::Blocking::Outcome
        AgeSh::Server::Blocking::Outcome.new(AgeSh::Server::Blocking::Result::Done, @status)
      end
    end

    # A pool that answers with a fixed status and payload, so a shadow
    # helper answer of any shape, however short, can be driven.
    private class StubShadowEntryPool < AgeSh::Server::Blocking::Pool
      @status : Int32
      @data : Bytes

      def initialize(@status : Int32, @data : Bytes)
        super(1, 1.second, 1)
      end

      def call(key : String, work : LibBlocking::Work, input : Bytes = Bytes.empty,
               arg : Int64 = 0_i64, arg2 : Int64 = 0_i64,
               closed : Proc(Bool) = AgeSh::Server::Blocking::NEVER_CLOSED,
               timeout : Time::Span = 1.second, local : Bool = false,
               subject : String? = nil) : AgeSh::Server::Blocking::Outcome
        AgeSh::Server::Blocking::Outcome.new(AgeSh::Server::Blocking::Result::Done, @status, @data)
      end
    end

    # The helper's answer is the expiry as an Int64 and the lock flag as a
    # byte, nine bytes in all. A shorter one is a broken lookup, and must
    # fail closed the way a lookup that could not be made does.
    describe "an account whose shadow helper answers with a truncated entry" do
      it "fails closed with the unknown refusal when locked logins are permitted" do
        refusal = AgeSh::Server::AccountPolicy.shadow_refusal(
          "aged-account", true, LibC::UidT.new(1000), false,
          pool: StubShadowEntryPool.new(0, Bytes.new(8)), root: true)
        assert_equal AgeSh::Server::AccountPolicy::UNKNOWN_REFUSAL, refusal
      end

      it "fails closed with the policy refusal when the lock has to be checked" do
        refusal = AgeSh::Server::AccountPolicy.shadow_refusal(
          "aged-account", false, LibC::UidT.new(1000), false,
          pool: StubShadowEntryPool.new(0, Bytes.new(4)), root: false)
        assert_equal AgeSh::Server::AccessPolicy::REFUSAL, refusal
      end

      it "carries on for a whole entry, unset expiry and no lock" do
        whole = Bytes.new(8) { 0xFF_u8 } + Bytes[0_u8]
        refusal = AgeSh::Server::AccountPolicy.shadow_refusal(
          "aged-account", true, LibC::UidT.new(1000), false,
          pool: StubShadowEntryPool.new(0, whole), root: true)
        assert_nil refusal
      end
    end

    # PROTOCOL.md: an account past its shadow expiry is always refused, and only
    # a root server enforces the expiry. When the entry cannot be read at all —
    # ENOENT or ESRCH from a degraded name service, or an entry that transiently
    # disappeared — a root server must fail closed rather than let an account
    # expired with `chage -E 0` slip in.
    describe "an account whose shadow entry cannot be read" do
      it "refuses when the entry is missing (ENOENT) and the server runs as root" do
        refusal = AgeSh::Server::AccountPolicy.shadow_refusal(
          "aged-account", true, LibC::UidT.new(1000), false,
          pool: StubShadowPool.new(Errno::ENOENT.value), root: true)
        assert_equal AgeSh::Server::AccountPolicy::UNKNOWN_REFUSAL, refusal
      end

      it "refuses on ESRCH too when the server runs as root" do
        refusal = AgeSh::Server::AccountPolicy.shadow_refusal(
          "aged-account", true, LibC::UidT.new(1000), false,
          pool: StubShadowPool.new(Errno::ESRCH.value), root: true)
        assert_equal AgeSh::Server::AccountPolicy::UNKNOWN_REFUSAL, refusal
      end

      it "carries on for a server that is not root, which cannot read shadow anyway" do
        refusal = AgeSh::Server::AccountPolicy.shadow_refusal(
          "aged-account", true, LibC::UidT.new(1000), false,
          pool: StubShadowPool.new(Errno::ENOENT.value), root: false)
        assert_nil refusal
      end
    end

    # The refusal lines are rate-limited per fixed forensic key, so a key
    # holder whose account is locked, expired or unreadable can reconnect in a
    # tight loop without flooding the log (issue #148).
    describe "throttled refusal log lines" do
      it "logs one locked-account line per interval, however often the account is refused" do
        now = Time.instant
        log = AgeSh::Server::LogThrottle.new(60.seconds, clock: -> { now })
        with_refusal_log_captured do |log_out|
          3.times do
            refusal = AgeSh::Server::AccountPolicy.shadow_refusal(
              "aged-account", false, LibC::UidT.new(1000), false,
              pool: StubShadowEntryPool.new(0, locked_shadow_entry), root: true, log: log)
            assert_equal AgeSh::Server::AccessPolicy::REFUSAL, refusal
          end
          lines = log_out.to_s.lines
          assert_equal 1, lines.size
          assert_includes lines[0], "the account is locked"

          # The next window logs again, and says how many lines it swallowed.
          now += 61.seconds
          AgeSh::Server::AccountPolicy.shadow_refusal(
            "aged-account", false, LibC::UidT.new(1000), false,
            pool: StubShadowEntryPool.new(0, locked_shadow_entry), root: true, log: log)
          lines = log_out.to_s.lines
          assert_equal 2, lines.size
          assert_includes lines.last, "2 similar suppressed"
        end
      end

      it "logs one too-short-entry line per interval" do
        now = Time.instant
        log = AgeSh::Server::LogThrottle.new(60.seconds, clock: -> { now })
        with_refusal_log_captured do |log_out|
          3.times do
            refusal = AgeSh::Server::AccountPolicy.shadow_refusal(
              "aged-account", true, LibC::UidT.new(1000), false,
              pool: StubShadowEntryPool.new(0, Bytes.new(8)), root: true, log: log)
            assert_equal AgeSh::Server::AccountPolicy::UNKNOWN_REFUSAL, refusal
          end
          assert_equal 1, log_out.to_s.lines.size

          now += 61.seconds
          AgeSh::Server::AccountPolicy.shadow_refusal(
            "aged-account", true, LibC::UidT.new(1000), false,
            pool: StubShadowEntryPool.new(0, Bytes.new(8)), root: true, log: log)
          lines = log_out.to_s.lines
          assert_equal 2, lines.size
          assert_includes lines.last, "2 similar suppressed"
        end
      end

      it "logs one lock-unchecked line per interval when the entry cannot be read" do
        now = Time.instant
        log = AgeSh::Server::LogThrottle.new(60.seconds, clock: -> { now })
        with_refusal_log_captured do |log_out|
          3.times do
            refusal = AgeSh::Server::AccountPolicy.shadow_refusal(
              "aged-account", false, LibC::UidT.new(1000), false,
              pool: StubShadowPool.new(Errno::EACCES.value), root: false, log: log)
            assert_equal AgeSh::Server::AccessPolicy::REFUSAL, refusal
          end
          lines = log_out.to_s.lines
          assert_equal 1, lines.size
          assert_includes lines[0], "its lock cannot be checked"

          now += 61.seconds
          AgeSh::Server::AccountPolicy.shadow_refusal(
            "aged-account", false, LibC::UidT.new(1000), false,
            pool: StubShadowPool.new(Errno::EACCES.value), root: false, log: log)
          lines = log_out.to_s.lines
          assert_equal 2, lines.size
          assert_includes lines.last, "2 similar suppressed"
        end
      end

      it "logs one unreadable-entry line per interval for a root server" do
        now = Time.instant
        log = AgeSh::Server::LogThrottle.new(60.seconds, clock: -> { now })
        with_refusal_log_captured do |log_out|
          3.times do
            refusal = AgeSh::Server::AccountPolicy.shadow_refusal(
              "aged-account", true, LibC::UidT.new(1000), false,
              pool: StubShadowPool.new(Errno::ENOENT.value), root: true, log: log)
            assert_equal AgeSh::Server::AccountPolicy::UNKNOWN_REFUSAL, refusal
          end
          assert_equal 1, log_out.to_s.lines.size

          now += 61.seconds
          AgeSh::Server::AccountPolicy.shadow_refusal(
            "aged-account", true, LibC::UidT.new(1000), false,
            pool: StubShadowPool.new(Errno::ENOENT.value), root: true, log: log)
          lines = log_out.to_s.lines
          assert_equal 2, lines.size
          assert_includes lines.last, "2 similar suppressed"
        end
      end

      it "keeps one kind of refusal from evicting the lines of another" do
        now = Time.instant
        log = AgeSh::Server::LogThrottle.new(60.seconds, clock: -> { now })
        with_refusal_log_captured do |log_out|
          3.times do
            AgeSh::Server::AccountPolicy.shadow_refusal(
              "aged-account", false, LibC::UidT.new(1000), false,
              pool: StubShadowEntryPool.new(0, locked_shadow_entry), root: true, log: log)
          end
          AgeSh::Server::AccountPolicy.shadow_refusal(
            "aged-account", true, LibC::UidT.new(1000), false,
            pool: StubShadowPool.new(Errno::ENOENT.value), root: true, log: log)

          lines = log_out.to_s.lines
          assert_equal 2, lines.size
          assert lines.any?(&.includes?("the account is locked"))
          assert lines.any?(&.includes?("Cannot read the shadow entry"))
        end
      end
    end
  {% end %}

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

  # The nologin stat runs on a helper thread through the blocking pool, so a
  # hung mount cannot stall the scheduler, and a state the helper cannot read
  # refuses the session, fail closed as the other policy checks are (issue #171).
  describe ".refusal reads the nologin file through the blocking pool" do
    it "refuses a non-root account when the helper reports the file present" do
      present = AgeSh::Server::Blocking::Outcome.new(
        AgeSh::Server::Blocking::Result::Done, 0, Bytes[1_u8])
      assert_equal AgeSh::Server::AccountPolicy::NOLOGIN_REFUSAL,
        AgeSh::Server::AccountPolicy.refusal(policy_user(1000), nologin_path: "/any/nologin",
          pool: StubOutcomePool.new(present))
    end

    it "fails closed and refuses when the helper cannot answer in time" do
      timed_out = AgeSh::Server::Blocking::Outcome.new(AgeSh::Server::Blocking::Result::TimedOut)
      assert_equal AgeSh::Server::AccessPolicy::REFUSAL,
        AgeSh::Server::AccountPolicy.refusal(policy_user(1000), nologin_path: "/any/nologin",
          pool: StubOutcomePool.new(timed_out))
    end

    it "fails closed and refuses when the stat fails for a reason other than absence" do
      denied = AgeSh::Server::Blocking::Outcome.new(
        AgeSh::Server::Blocking::Result::Done, Errno::EACCES.value)
      assert_equal AgeSh::Server::AccessPolicy::REFUSAL,
        AgeSh::Server::AccountPolicy.refusal(policy_user(1000), nologin_path: "/any/nologin",
          pool: StubOutcomePool.new(denied))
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

  describe "the subject the shell resolution is charged to" do
    it "is the subject unrestricted_shell? is given, not the path key" do
      pool = SubjectCapturingPool.new { |_| "/bin/sh".to_slice }
      assert AgeSh::Server::AccountPolicy.unrestricted_shell?("/bin/sh", pool: pool, subject: "1000")
      lookup = pool.lookups.find(&.key.starts_with?("path:"))
      refute_nil lookup
      assert_equal "1000", lookup.try(&.subject)
    end

    it "is the account's uid when refusal checks a command's shell" do
      pool = SubjectCapturingPool.new do |key|
        if key.starts_with?("path:")
          "/bin/sh".to_slice
        elsif key.starts_with?("uid:")
          Bytes.new(8) { 0xFF_u8 } + Bytes[0_u8]
        else
          Bytes.empty
        end
      end
      assert_nil AgeSh::Server::AccountPolicy.refusal(policy_user(1000), command: true, nologin_path: NO_NOLOGIN, pool: pool)
      lookup = pool.lookups.find(&.key.starts_with?("path:"))
      refute_nil lookup
      assert_equal "1000", lookup.try(&.subject)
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

private def policy_for(deny_users : Array(String), no_root : Bool) : AgeSh::Server::AccessPolicy
  AgeSh::Server::AccessPolicy.new(deny_users: deny_users, permit_root: !no_root)
end

describe "access control" do
  it "refuses an account in a deny list with a generic message" do
    name = System::User.find_by(id: LibC.getuid.to_s).username
    ready, message = session_answer("/bin/sh", shell_setup, access: policy_for([name], false))
    refute ready, "a denied user got a session"
    assert_equal AgeSh::Server::AccessPolicy::REFUSAL, message
  end

  it "refuses uid 0 when root login is off" do
    ready, message = session_answer("/bin/sh", exec_setup, uid: 0_u32, access: policy_for([] of String, true))
    refute ready
    assert_equal AgeSh::Server::AccessPolicy::REFUSAL, message
  end

  it "refuses an account outside every allow list" do
    access = AgeSh::Server::AccessPolicy.new(allow_users: ["somebody-else"])
    ready, message = session_answer("/bin/sh", exec_setup, access: access)
    refute ready
    assert_equal AgeSh::Server::AccessPolicy::REFUSAL, message
  end

  it "lets an allowed account through" do
    name = System::User.find_by(id: LibC.getuid.to_s).username
    access = AgeSh::Server::AccessPolicy.new(allow_users: [name])
    ready, message = session_answer("/bin/sh", exec_setup, access: access)
    assert ready, message
  end
end

private def alice : AgeSh::UserInfo
  AgeSh::UserInfo.new("alice", 1000_u32, 1000_u32, "/", "/bin/sh")
end

private def alice_groups : Array(String)
  ["alice", "staff"]
end

describe AgeSh::Server::AccessPolicy do
  it "allows everyone by default and never resolves groups" do
    policy = AgeSh::Server::AccessPolicy.new
    refute policy.restricts?
    assert_nil policy.denial(alice) { raise "resolved groups" }
  end

  it "lets a deny list win over an allow list" do
    policy = AgeSh::Server::AccessPolicy.new(allow_users: ["alice"], deny_users: ["alice"])
    refute_nil policy.denial(alice) { alice_groups }
  end

  it "matches groups, primary or supplementary" do
    assert_nil AgeSh::Server::AccessPolicy.new(allow_groups: ["staff"]).denial(alice) { alice_groups }
    refute_nil AgeSh::Server::AccessPolicy.new(allow_groups: ["wheel"]).denial(alice) { alice_groups }
    refute_nil AgeSh::Server::AccessPolicy.new(deny_groups: ["staff"]).denial(alice) { alice_groups }
  end

  it "accepts a user from either allow list" do
    policy = AgeSh::Server::AccessPolicy.new(allow_users: ["bob"], allow_groups: ["staff"])
    assert_nil policy.denial(alice) { alice_groups }
  end

  it "refuses uid 0 only without root login" do
    root = AgeSh::UserInfo.new("root", 0_u32, 0_u32, "/", "/bin/sh")
    assert_nil AgeSh::Server::AccessPolicy.new.denial(root) { alice_groups }
    refute_nil AgeSh::Server::AccessPolicy.new(permit_root: false).denial(root) { alice_groups }
  end

  it "resolves the names of the current account's groups" do
    info = AgeSh::UserInfo.new(System::User.find_by(id: LibC.getuid.to_s).username, LibC.getuid, LibC.getgid, "/", "/bin/sh")
    refute_empty AgeSh::Server::AccessPolicy.group_names(info)
  end

  # A deny list that cannot be checked must not let the account through.
  it "refuses when the groups cannot be resolved and a deny list needs them" do
    denied = AgeSh::Server::AccessPolicy.new(deny_groups: ["contractors"])
    refute_nil denied.denial(alice) { nil }
    allowed = AgeSh::Server::AccessPolicy.new(allow_groups: ["staff"])
    refute_nil allowed.denial(alice) { nil }
    by_name = AgeSh::Server::AccessPolicy.new(allow_users: ["alice"], allow_groups: ["staff"])
    assert_nil by_name.denial(alice) { nil }
  end

  it "resolves as many groups as the kernel allows" do
    assert_equal 65_536, AgeSh::UserSession::GroupList::MAX_GROUPS
  end
end
