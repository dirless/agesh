require "../support/minitest_helper"

# Crystal's stdlib does not declare getgroups; the root-session spec reads the
# supplementary groups back with it.
lib LibC
  fun getgroups(size : Int, list : GidT*) : Int
end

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

private def with_slave_pty(&)
  master_fd, slave_path = AgeSh::PTY.allocate
  slave_fd = LibC.open(slave_path, LibC::O_RDWR | LibC::O_NOCTTY | LibC::O_CLOEXEC)
  begin
    raise "cannot open #{slave_path}: #{Errno.value}" if slave_fd < 0
    yield slave_fd
  ensure
    LibC.close(slave_fd) if slave_fd >= 0
    LibC.close(master_fd)
  end
end

private def terminal_stat(fd : Int32) : LibC::Stat
  stat = uninitialized LibC::Stat
  raise "fstat failed: #{Errno.value}" if LibC.fstat(fd, pointerof(stat)) < 0
  stat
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

    it "keeps going when an unprivileged server already runs as the target user" do
      skip "the server is root" if LibC.geteuid == 0

      info = AgeSh::UserInfo.new(ENV["USER"]? || "root", LibC.getuid, LibC.getgid, "/", "/bin/sh")
      assert_equal 0, drop_privileges_exit_code(info)
    end

    it "installs the resolved groups when root logs in as root" do
      skip "the server is not root" unless LibC.geteuid == 0

      # A gid no group file need name: setgroups(2) takes any gid, and the
      # resolved list must replace it even though the ids already match.
      root_gid = LibC::GidT.new!(0)
      daemon_gid = LibC::GidT.new!(424_242)
      info = AgeSh::UserInfo.new("root", LibC::UidT.new!(0), root_gid, "/root", "/bin/sh")
      groups = AgeSh::UserSession::GroupList.new([root_gid])

      # The suite process keeps its own supplementary groups, so a forked
      # "daemon" installs them first and forks the session child from there.
      # Both children make LibC-only calls, the way a session child does.
      pid = LibC.fork
      raise "fork failed: #{Errno.value}" if pid < 0

      if pid == 0
        daemon_groups = uninitialized LibC::GidT[1]
        daemon_groups[0] = daemon_gid
        if LibC.setgroups(1, daemon_groups.to_unsafe) < 0
          LibC._exit(2)
        end

        child = LibC.fork
        if child == 0
          AgeSh::UserSession.drop_privileges(info, groups)
          buffer = uninitialized LibC::GidT[16]
          count = LibC.getgroups(buffer.size, buffer)
          LibC._exit(count == 1 && buffer[0] == root_gid ? 0 : 1)
        elsif child > 0
          status = uninitialized LibC::Int
          LibC.waitpid(child, pointerof(status), 0)
          # WIFEXITED and WEXITSTATUS, without a Crystal runtime call in the
          # forked daemon.
          LibC._exit((status & 0x7f) == 0 ? (status >> 8) & 0xff : 1)
        else
          LibC._exit(4)
        end
      end

      assert_equal 0, AgeSh::UserSession.exit_code(AgeSh::UserSession.wait(pid))
    end
  end

  describe ".dup_or_die" do
    it "ends the child when dup2 fails" do
      pid = LibC.fork
      raise "fork failed: #{Errno.value}" if pid < 0

      if pid == 0
        AgeSh::UserSession.dup_or_die(-1, 2)
        LibC._exit(0)
      end

      assert_equal 1, AgeSh::UserSession.exit_code(AgeSh::UserSession.wait(pid))
    end

    it "keeps going when dup2 succeeds" do
      pid = LibC.fork
      raise "fork failed: #{Errno.value}" if pid < 0

      if pid == 0
        fd = LibC.open("/dev/null".to_unsafe, LibC::O_WRONLY)
        AgeSh::UserSession.dup_or_die(fd, 2)
        LibC._exit(fd >= 0 ? 0 : 1)
      end

      assert_equal 0, AgeSh::UserSession.exit_code(AgeSh::UserSession.wait(pid))
    end
  end

  describe ".setsid_or_die" do
    it "ends the child when setsid fails" do
      # A process that already leads a group of its own cannot call setsid
      # again: the second call fails with EPERM, the same state a child pid
      # colliding with a reaped group leader leaves it in (issue #166).
      pid = LibC.fork
      raise "fork failed: #{Errno.value}" if pid < 0

      if pid == 0
        LibC.setsid
        AgeSh::UserSession.setsid_or_die
        LibC._exit(0)
      end

      assert_equal 1, AgeSh::UserSession.exit_code(AgeSh::UserSession.wait(pid))
    end

    it "keeps going when setsid succeeds" do
      pid = LibC.fork
      raise "fork failed: #{Errno.value}" if pid < 0

      if pid == 0
        AgeSh::UserSession.setsid_or_die
        # The child leads a group of its own now: its pid is its group id.
        LibC._exit(LibC.getpgid(0) == LibC.getpid ? 0 : 1)
      end

      assert_equal 0, AgeSh::UserSession.exit_code(AgeSh::UserSession.wait(pid))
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

  describe ".assign_terminal" do
    # Handing a terminal to somebody else takes root; to oneself it does not, so
    # the mode and the failure paths are testable without it.
    it "lets the tty group write when the slave belongs to it" do
      with_slave_pty do |slave|
        LibC.fchmod(slave, 0o666)
        AgeSh::UserSession.assign_terminal(slave, LibC.getuid, terminal_stat(slave).st_gid)

        stat = terminal_stat(slave)
        assert_equal LibC.getuid, stat.st_uid
        assert_equal 0o620, (stat.st_mode & 0o7777).to_i
      end
    end

    it "gives the group nothing when it is not the tty group, and keeps the group" do
      with_slave_pty do |slave|
        gid = terminal_stat(slave).st_gid
        [gid + 1, nil].each do |tty_gid|
          LibC.fchmod(slave, 0o666)
          AgeSh::UserSession.assign_terminal(slave, LibC.getuid, tty_gid)

          assert_equal 0o600, (terminal_stat(slave).st_mode & 0o7777).to_i
          assert_equal gid, terminal_stat(slave).st_gid
        end
      end
    end

    it "raises when the owner cannot be changed" do
      skip "the server is root" if LibC.geteuid == 0

      with_slave_pty do |slave|
        error = assert_raises(AgeSh::Error) do
          AgeSh::UserSession.assign_terminal(slave, LibC.getuid + 1)
        end
        assert_includes error.message.to_s, "fchown"
      end
    end

    it "raises on a descriptor that is not open" do
      assert_raises(AgeSh::Error) do
        AgeSh::UserSession.assign_terminal(-1, LibC.getuid)
      end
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
    it "uses a fixed PATH that differs for root" do
      user = AgeSh::UserInfo.new("age", 1000, 1000, "/home/age", "/bin/sh")
      root = AgeSh::UserInfo.new("root", 0, 0, "/root", "/bin/sh")
      assert_equal "/usr/local/bin:/usr/bin:/bin", AgeSh::UserSession.build_env(user).path
      assert_equal "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", AgeSh::UserSession.build_env(root).path
    end

    it "ignores the server's PATH and LANG but accepts the client's LANG" do
      old_path, old_lang = ENV["PATH"]?, ENV["LANG"]?
      begin
        ENV["PATH"] = "/home/admin/bin:/usr/bin"
        ENV["LANG"] = "xx_XX.UTF-8"
        info = AgeSh::UserInfo.new("age", 1000, 1000, "/home/age", "/bin/sh")
        env = AgeSh::UserSession.build_env(info, "xterm")
        assert_equal "/usr/local/bin:/usr/bin:/bin", env["PATH"]?
        assert_equal "C.UTF-8", env["LANG"]?
        assert_equal "sr_RS.UTF-8", AgeSh::UserSession.build_env(info, "xterm", {"LANG" => "sr_RS.UTF-8"})["LANG"]?
      ensure
        old_path ? (ENV["PATH"] = old_path) : ENV.delete("PATH")
        old_lang ? (ENV["LANG"] = old_lang) : ENV.delete("LANG")
      end
    end

    it "carries no other server variable into the session" do
      ENV["AGESH_SPEC_LEAK"] = "1"
      begin
        info = AgeSh::UserInfo.new("age", 1000, 1000, "/home/age", "/bin/sh")
        env = AgeSh::UserSession.build_env(info, "xterm")
        assert_nil env["AGESH_SPEC_LEAK"]?
        names = env.strings.map(&.split("=").first)
        names.sort!
        assert_equal %w[HOME LANG LOGNAME PATH SHELL TERM USER], names
      ensure
        ENV.delete("AGESH_SPEC_LEAK")
      end
    end

    it "names a login shell with a dash and the base name" do
      assert_equal "-bash", AgeSh::UserSession.login_argv0("/usr/bin/bash")
      assert_equal "-sh", AgeSh::UserSession.login_argv0("/bin/sh")
    end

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

    it "does not forward interpreter and shell option variables" do
      info = AgeSh::UserInfo.new("age", 1000, 1000, "/home/age", "/bin/sh")
      hooks = {
        "SHELLOPTS"  => "xtrace",
        "PS4"        => "x",
        "PERL5OPT"   => "x",
        "PERL5LIB"   => "x",
        "PYTHONPATH" => "x",
      }
      env = AgeSh::UserSession.build_env(info, "xterm", hooks)

      hooks.each_key { |key| assert_nil env[key]?, key }
    end

    it "forwards locale and time zone settings" do
      info = AgeSh::UserInfo.new("age", 1000, 1000, "/home/age", "/bin/sh")
      settings = {
        "LANG"        => "sr_RS.UTF-8@latin",
        "LC_ALL"      => "C",
        "LC_MESSAGES" => "el_GR.UTF-8",
        "TZ"          => "Europe/Athens",
      }
      env = AgeSh::UserSession.build_env(info, "xterm", settings)

      settings.each { |key, value| assert_equal value, env[key]? }
    end

    it "accepts the usual forms of TZ" do
      ["UTC", ":Europe/Athens", "Etc/GMT+3", "<+03>-3", "EET-2EEST,M3.5.0/3,M10.5.0/4"].each do |zone|
        assert AgeSh::UserSession.client_env_value?("TZ", zone), zone
      end
    end

    it "refuses a TZ that points outside the zone database" do
      ["", "/etc/passwd", ":/etc/passwd", "../../etc/passwd", "Europe/../../x", ":", "UTC\n", "UTC\0"].each do |zone|
        refute AgeSh::UserSession.client_env_value?("TZ", zone), zone.inspect
      end
    end

    it "refuses terminal and locale values that are not plain names" do
      ["TERM", "COLORTERM", "LANG", "LC_ALL"].each do |key|
        ["", "/tmp/x", "a/b", "..", "a b", "x\n", "x\0", "a" * 65, String.new(Bytes[0x61, 0xff])].each do |value|
          refute AgeSh::UserSession.client_env_value?(key, value), "#{key}=#{value.inspect}"
        end
      end
    end

    it "falls back to a dumb terminal when the requested type is refused" do
      info = AgeSh::UserInfo.new("age", 1000, 1000, "/home/age", "/bin/sh")

      ["", "../x", "/tmp/x"].each do |term_type|
        assert_equal "dumb", AgeSh::UserSession.build_env(info, term_type)["TERM"]?
      end
      env = AgeSh::UserSession.build_env(info, "xterm", {"TERM" => "/tmp/x"})
      assert_equal "xterm", env["TERM"]?
    end

    it "allows only the listed keys" do
      ["TERM", "COLORTERM", "LANG", "LC_CTYPE", "TZ"].each do |key|
        assert AgeSh::UserSession.client_env_key?(key), key
      end
      ["", "PATH", "PATH=extra", "LC_", "LC_ALL=x", "LC_ALL\n", "LANGUAGE", "TERMINFO", "LD_PRELOAD"].each do |key|
        refute AgeSh::UserSession.client_env_key?(key), key.inspect
      end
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
