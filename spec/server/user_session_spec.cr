require "../support/minitest_helper"

# Runs `drop_privileges` in a forked child, the way a session child does, and
# returns its exit code. The refusal goes to the child's stderr, which is
# pointed at /dev/null so the suite output stays readable.
private def drop_privileges_exit_code(user_info : AgeSh::UserInfo) : Int32
  dev_null = "/dev/null".to_unsafe
  pid = LibC.fork
  raise "fork failed: #{Errno.value}" if pid < 0

  if pid == 0
    fd = LibC.open(dev_null, LibC::O_WRONLY)
    LibC.dup2(fd, 2) if fd >= 0
    AgeSh::UserSession.drop_privileges(user_info)
    LibC._exit(0)
  end

  AgeSh::UserSession.exit_code(AgeSh::UserSession.wait(pid))
end

describe AgeSh::UserSession do
  describe ".wait" do
    it "reports the child's exit code after Crystal's reaper already reaped it" do
      pid = LibC.fork
      LibC._exit(3) if pid == 0

      # Let the SIGCHLD reaper win the race this test is about.
      sleep 100.milliseconds

      status = AgeSh::UserSession.wait(pid)
      assert_equal 3, AgeSh::UserSession.exit_code(status)
    end
  end

  describe ".drop_privileges" do
    it "refuses to run a session as a uid the server does not have" do
      # As root the drop really happens, so only the non-root path is testable.
      skip "the server is root" if LibC.getuid == 0

      info = AgeSh::UserInfo.new("agesh-somebody-else", LibC.getuid + 1, LibC.getgid, "/", "/bin/sh")
      assert_equal 1, drop_privileges_exit_code(info)
    end

    it "refuses to run a session as a gid the server does not have" do
      skip "the server is root" if LibC.getuid == 0

      info = AgeSh::UserInfo.new(ENV["USER"]? || "nobody", LibC.getuid, LibC.getgid + 1, "/", "/bin/sh")
      assert_equal 1, drop_privileges_exit_code(info)
    end

    it "keeps going when the server already runs as the target user" do
      info = AgeSh::UserInfo.new(ENV["USER"]? || "root", LibC.getuid, LibC.getgid, "/", "/bin/sh")
      assert_equal 0, drop_privileges_exit_code(info)
    end
  end

  describe ".apply_rlimits" do
    it "caps the address space, CPU time and process count of the session" do
      # The limits only show up inside the process that set them, so a child
      # reports by exit code which ones did not take.
      pid = LibC.fork
      raise "fork failed: #{Errno.value}" if pid < 0

      if pid == 0
        AgeSh::UserSession.apply_rlimits
        status = 0
        limit = uninitialized LibC::Rlimit
        {% if flag?(:linux) %}
          unless LibC.getrlimit(LibC::RLIMIT_AS, pointerof(limit)) == 0 &&
                 limit.rlim_cur == AgeSh::UserSession::RLIMIT_AS_BYTES
            status |= 1
          end
        {% end %}
        unless LibC.getrlimit(LibC::RLIMIT_CPU, pointerof(limit)) == 0 &&
               limit.rlim_cur == AgeSh::UserSession::RLIMIT_CPU_SECS
          status |= 2
        end
        unless LibC.getrlimit(LibC::RLIMIT_NPROC, pointerof(limit)) == 0 &&
               limit.rlim_cur == AgeSh::UserSession::RLIMIT_NPROC_MAX
          status |= 4
        end
        LibC._exit(status)
      end

      assert_equal 0, AgeSh::UserSession.exit_code(AgeSh::UserSession.wait(pid))
    end
  end

  describe ".spawn_with_master" do
    it "refuses a user without a home directory instead of using the server's cwd" do
      info = AgeSh::UserInfo.new("agesh-homeless", LibC.getuid, LibC.getgid, nil, "/bin/sh")

      # The refusal happens before the pty is opened, so the paths are unused.
      assert_raises(AgeSh::Error) do
        AgeSh::UserSession.spawn_with_master(-1, "/nonexistent", info, "xterm", 24_u32, 80_u32)
      end
    end

    it "treats an empty home directory as missing" do
      info = AgeSh::UserInfo.new("agesh-homeless", LibC.getuid, LibC.getgid, "", "/bin/sh")

      assert_raises(AgeSh::Error) do
        AgeSh::UserSession.spawn_with_master(-1, "/nonexistent", info, "xterm", 24_u32, 80_u32)
      end
    end
  end

  describe ".build_env" do
    it "keeps the identity variables of the trusted record" do
      info = AgeSh::UserInfo.new("age", 1000, 1000, "/home/age", "/bin/zsh")
      env = AgeSh::UserSession.build_env(info, "xterm", {
        "HOME"    => "/home/attacker",
        "PATH"    => "/attacker/bin",
        "USER"    => "attacker",
        "LOGNAME" => "attacker",
        "SHELL"   => "/bin/sh",
      })

      assert_equal "/home/age", env["HOME"]?
      assert_equal "age", env["USER"]?
      assert_equal "age", env["LOGNAME"]?
      assert_equal "/bin/zsh", env["SHELL"]?
      refute_equal "/attacker/bin", env.path
    end

    it "drops loader and shell hooks but keeps terminal settings" do
      info = AgeSh::UserInfo.new("age", 1000, 1000, "/home/age", "/bin/sh")
      env = AgeSh::UserSession.build_env(info, "xterm", {
        "LD_PRELOAD"            => "/tmp/evil.so",
        "LD_LIBRARY_PATH"       => "/tmp",
        "DYLD_INSERT_LIBRARIES" => "/tmp/evil.dylib",
        "BASH_ENV"              => "/tmp/evil.sh",
        "GCONV_PATH"            => "/tmp",
        "TERM"                  => "screen-256color",
        "TZ"                    => "UTC",
        "COLORTERM"             => "truecolor",
      })

      assert_nil env["LD_PRELOAD"]?
      assert_nil env["LD_LIBRARY_PATH"]?
      assert_nil env["DYLD_INSERT_LIBRARIES"]?
      assert_nil env["BASH_ENV"]?
      assert_nil env["GCONV_PATH"]?
      assert_equal "screen-256color", env["TERM"]?
      assert_equal "UTC", env["TZ"]?
      assert_equal "truecolor", env["COLORTERM"]?
    end

    it "refuses a client key that would forge an entry of its own" do
      refute AgeSh::UserSession.client_env_key?("LD_PRELOAD")
      refute AgeSh::UserSession.client_env_key?("PATH=extra")
      refute AgeSh::UserSession.client_env_key?("")
      assert AgeSh::UserSession.client_env_key?("TERM")
    end
  end
end

describe AgeSh::UserInfo do
  describe ".lookup" do
    it "returns the passwd entry of the current user" do
      username = ENV["USER"]? || "root"
      info = AgeSh::UserInfo.lookup(username)

      refute_nil info
      assert_equal username, info.try(&.username)
      assert_equal LibC.getuid, info.try(&.uid)
    end

    it "returns nil for a user that does not exist" do
      assert_nil AgeSh::UserInfo.lookup("agesh-no-such-user-#{Random.rand(1_000_000)}")
    end

    it "answers concurrent lookups without crossing the streams" do
      username = ENV["USER"]? || "root"
      expected = AgeSh::UserInfo.lookup(username) || raise "no passwd entry for #{username}"
      mismatches = Channel(Int32).new(8)

      # getpwnam would hand every fiber the same static buffer, so a race shows
      # up as another user's uid or home in one of these results.
      8.times do
        spawn do
          info = AgeSh::UserInfo.lookup(username)
          unless info && info.uid == expected.uid && info.home == expected.home
            mismatches.send(1)
          end
        end
      end

      select
      when mismatches.receive
        flunk "a concurrent lookup returned a different user"
      when timeout(2.seconds)
        # Nothing crossed; the lookups agreed.
      end
    end
  end
end
