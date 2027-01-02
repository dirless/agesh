require "socket"
require "system/user"
require "../support/minitest_helper"

# A Connection subclass that exposes the private shell-session handler, so the
# spec can drive the abort path without a full protocol run.
private class ShellAbortProbe < AgeSh::Server::Connection
  def shell_session(
    transport : AgeSh::Transport::Session,
    user_info : AgeSh::UserInfo,
    username : String,
    setup_data : Bytes,
    closed : Proc(Bool),
  ) : Nil
    handle_shell_session(transport, user_info, username, setup_data, closed)
  end
end

# The account the spec runs as: the session child is spawned for it, so its
# ids match and the privilege drop is the ordinary unprivileged one.
private def abort_username : String
  System::User.find_by(id: LibC.getuid.to_s).username
rescue System::User::NotFoundError
  ENV["USER"]? || "nobody"
end

# A shell that stays alive: it writes its own pid and the pid of a background
# process it started into files, then waits. The abort path has to reach both.
private class SleepyShell
  getter dir : String
  getter script : String
  getter pid_file : String
  getter background_pid_file : String

  def initialize
    @dir = File.tempname("agesh-shell-abort")
    Dir.mkdir_p(@dir, 0o700)
    @pid_file = File.join(@dir, "pid")
    @background_pid_file = File.join(@dir, "background-pid")
    @script = File.join(@dir, "sleepy.sh")
    File.write(@script, <<-SH
      #!/bin/sh
      echo $$ > #{@pid_file}
      sleep 30 &
      echo $! > #{@background_pid_file}
      wait
      SH
    )
    File.chmod(@script, 0o755)
  end

  def close : Nil
    File.delete(@pid_file) rescue nil
    File.delete(@background_pid_file) rescue nil
    File.delete(@script) rescue nil
    Dir.delete(@dir) rescue nil
  end
end

private def read_pid(path : String) : Int32
  Int32.new(File.read(path).strip)
end

# Whether the pid is gone within the span. The runtime reaps the session child
# as soon as it exits, and an orphaned background process is reaped by init, so
# a dead pid stops answering the liveness check.
private def dead_within?(pid : Int32, span : Time::Span) : Bool
  deadline = Time.instant + span
  while AgeSh::Server::ExecTeardown.child_alive?(pid) && Time.instant < deadline
    sleep 5.milliseconds
  end
  !AgeSh::Server::ExecTeardown.child_alive?(pid)
end

describe "a shell session whose client is gone before the session is ready" do
  it "kills the shell and its whole process group" do
    # The session child is forked under this user's RLIMIT_NPROC, which counts
    # every thread: without room the fork fails and the spec cannot tell a
    # server fault from a full process table, so it skips like the e2e specs.
    if reason = spec_fork_room_skip_reason
      raise Minitest::Skip.new("the session child #{reason}")
    end

    shell = SleepyShell.new
    listener = TCPServer.new("127.0.0.1", 0)
    client = TCPSocket.new("127.0.0.1", listener.local_address.port)
    server_socket = listener.accept
    # The server half is closed here, so the ready record cannot be written:
    # the abort path is the only way out of the session.
    server_socket.close

    username = abort_username
    info = AgeSh::UserInfo.lookup(username)
    home = info.try(&.home) || Dir.current
    user_info = AgeSh::UserInfo.new(username, LibC.getuid, LibC.getgid, home, shell.script)

    probe = ShellAbortProbe.new(
      server_socket, AgeSh::Server::Config.new, spec_host_key, peer: "spec"
    )
    transport = AgeSh::Transport::Session.new(
      Random::Secure.random_bytes(32), AgeSh::Transport::Role::Server
    )
    setup = AgeSh::Messages.write_session_setup("xterm", 24_u32, 80_u32, {} of String => String)

    begin
      # This spec drives the abort path that runs after the shell has spawned:
      # the client is gone by the time the ready record is written, not by the
      # time the session is forked. So the spawn must proceed, and `closed` is
      # false at the fork; the dead socket only makes the ready write fail.
      probe.shell_session(transport, user_info, username, setup, AgeSh::Server::Blocking::NEVER_CLOSED)

      pid = read_pid(shell.pid_file)
      background_pid = read_pid(shell.background_pid_file)
      assert dead_within?(pid, 2.seconds),
        "the shell pid=#{pid} survived the abort"
      assert dead_within?(background_pid, 2.seconds),
        "the shell's background process pid=#{background_pid} survived the abort"
    ensure
      client.close rescue nil
      listener.close rescue nil
      shell.close
    end
  end
end
