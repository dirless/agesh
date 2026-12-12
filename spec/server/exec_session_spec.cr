require "../support/minitest_helper"

describe AgeSh::UserSession::Env do
  it "keeps the C strings alive behind the pointer array" do
    info = AgeSh::UserInfo.new("age", 1000, 1000, "/home/age", "/bin/sh")
    env = AgeSh::UserSession.build_env(info, "xterm", {"LC_ALL" => "value"})

    assert_includes env.strings, "TERM=xterm"
    assert_includes env.strings, "HOME=/home/age"
    assert_includes env.strings, "USER=age"
    assert_includes env.strings, "LC_ALL=value"
    assert_equal env.strings.size + 1, env.pointers.size
    assert env.pointers.last.null?

    env.strings.each do |entry|
      refute entry.includes?('\0'), "#{entry.inspect} carries a NUL byte"
      assert_includes env.pointers, entry.to_unsafe
    end

    env.strings.each_with_index do |entry, index|
      assert_equal entry.to_unsafe, env.pointers[index]
      assert_equal entry, String.new(env.pointers[index])
    end

    assert_equal "/home/age", env["HOME"]?
    assert_nil env["AGESH_DEFINITELY_UNSET"]?
  end

  it "takes PATH from the server, never from the client" do
    info = AgeSh::UserInfo.new("age", 1000, 1000, "/home/age", "/bin/sh")
    env = AgeSh::UserSession.build_env(info, "xterm", {"PATH" => "/opt/bin"})

    refute_equal "/opt/bin", env.path
    refute_includes env.strings, "PATH=/opt/bin"
  end

  it "keeps TERM working for the pty session" do
    info = AgeSh::UserInfo.new("age", 1000, 1000, "/home/age", "/bin/sh")

    assert_includes AgeSh::UserSession.build_env(info, "xterm-256color").strings, "TERM=xterm-256color"
    assert_equal "xterm-256color", AgeSh::UserSession.build_env(info, "xterm-256color")["TERM"]?
  end

  # Needs a real privilege drop: run the specs as root, or under
  # `unshare --user --map-root-user --map-auto`.
  describe "parent death signal after the privilege drop" do
    it "is still set for an exec session" do
      skip "needs root and setpriv" unless LibC.geteuid == 0 && File.exists?("/usr/bin/setpriv")

      info = AgeSh::UserInfo.new("nobody", 1_u32, 1_u32, "/", "/bin/sh")
      child = AgeSh::ExecSession.spawn_with_pipes(["/usr/bin/setpriv", "--dump"], info)
      IO::FileDescriptor.new(child.stdin_fd).close
      stdout_io = IO::FileDescriptor.new(child.stdout_fd)
      stderr_io = IO::FileDescriptor.new(child.stderr_fd)
      begin
        assert_includes stdout_io.gets_to_end, "Parent death signal: KILL"
        AgeSh::UserSession.wait(child.child_pid)
      ensure
        stdout_io.close
        stderr_io.close
      end
    end

    it "is still set for a shell session" do
      skip "needs root and setpriv" unless LibC.geteuid == 0 && File.exists?("/usr/bin/setpriv")

      with_temp_dir do |dir|
        File.chmod(dir, 0o755)
        shell = File.join(dir, "agesh-shell")
        write_script(shell, "exec /usr/bin/setpriv --dump")
        info = AgeSh::UserInfo.new("nobody", 1_u32, 1_u32, "/", shell)
        master_fd, slave_path = AgeSh::PTY.allocate
        master = IO::FileDescriptor.new(master_fd)
        master.read_timeout = 10.seconds
        begin
          pid = AgeSh::UserSession.spawn_with_master(master_fd, slave_path, info, "dumb", 24_u32, 80_u32)
          output = String::Builder.new
          buffer = Bytes.new(4096)
          begin
            while (count = master.read(buffer)) > 0
              output.write(buffer[0, count])
            end
          rescue IO::Error
            # EIO: the child has closed the slave side.
          end
          AgeSh::UserSession.wait(pid)
          assert_includes output.to_s, "Parent death signal: KILL"
        ensure
          master.close
        end
      end
    end
  end
end

private def write_script(path : String, body : String) : Nil
  File.write(path, "#!/bin/sh\n#{body}\n")
  File.chmod(path, 0o755)
end

describe AgeSh::ExecSession do
  describe ".spawn_with_pipes" do
    it "refuses a user without a home directory instead of using the server's cwd" do
      info = AgeSh::UserInfo.new("agesh-homeless", LibC.getuid, LibC.getgid, nil, "/bin/sh")

      # The command exists, so the refusal is the missing home rather than the
      # command lookup, and nothing is forked.
      assert_raises(AgeSh::Error) { AgeSh::ExecSession.spawn_with_pipes(["/bin/sh"], info) }
    end
  end

  describe ".spawn_with_pipes umask" do
    it "gives the command a 022 umask however loose the server's is" do
      info = AgeSh::UserInfo.new("agesh-umask", LibC.getuid, LibC.getgid, "/", "/bin/sh")
      previous = LibC.umask(0)
      begin
        child = AgeSh::ExecSession.spawn_with_pipes(["/bin/sh", "-c", "umask"], info)
        stdin_io = IO::FileDescriptor.new(child.stdin_fd)
        stdout_io = IO::FileDescriptor.new(child.stdout_fd)
        stderr_io = IO::FileDescriptor.new(child.stderr_fd)
        begin
          stdin_io.close
          stdout_io.read_timeout = 10.seconds
          assert_equal "0022", stdout_io.gets_to_end.strip
          AgeSh::UserSession.wait(child.child_pid)
        ensure
          stdout_io.close rescue nil
          stderr_io.close rescue nil
        end
      ensure
        LibC.umask(previous)
      end
    end
  end

  describe ".resolve_path" do
    it "takes a path containing a separator as-is" do
      assert_equal "/bin/sh", AgeSh::ExecSession.resolve_path("/bin/sh", "/nonexistent")
    end

    it "returns nil for a path that is not there" do
      assert_nil AgeSh::ExecSession.resolve_path("./definitely-not-a-tool", "/usr/bin")
      assert_nil AgeSh::ExecSession.resolve_path("/nonexistent/tool", "/usr/bin")
    end

    it "finds a bare name in the supplied PATH" do
      with_temp_dir do |dir|
        program = File.join(dir, "agesh-fake-command")
        File.write(program, "#!/bin/sh\n")
        File.chmod(program, 0o755)

        assert_equal program, AgeSh::ExecSession.resolve_path("agesh-fake-command", "/usr/bin:#{dir}")
        assert_equal program, AgeSh::ExecSession.resolve_path("agesh-fake-command", "#{dir}:/usr/bin")
      end
    end

    it "makes a relative program absolute, since the child chdirs home first" do
      with_temp_dir do |dir|
        program = File.join(dir, "agesh-relative-command")
        File.write(program, "#!/bin/sh\n")
        File.chmod(program, 0o755)

        relative = Path[program].relative_to(Dir.current).to_s
        refute relative.starts_with?('/'), "#{relative.inspect} is not relative"
        assert_equal program, AgeSh::ExecSession.resolve_path(relative, "/usr/bin")
      end
    end

    it "skips a PATH entry that has no execute bit, like execvp does" do
      with_temp_dir do |dir|
        program = File.join(dir, "agesh-not-executable")
        File.write(program, "#!/bin/sh\n")
        File.chmod(program, 0o644)

        assert_nil AgeSh::ExecSession.resolve_path("agesh-not-executable", dir)
      end
    end

    it "keeps searching after a non-executable entry when a later one works" do
      with_temp_dir do |dir|
        blocked = File.join(dir, "blocked")
        Dir.mkdir_p(blocked)
        File.write(File.join(blocked, "agesh-twice"), "")
        File.chmod(File.join(blocked, "agesh-twice"), 0o644)

        good = File.join(dir, "good")
        Dir.mkdir_p(good)
        usable = File.join(good, "agesh-twice")
        File.write(usable, "#!/bin/sh\n")
        File.chmod(usable, 0o755)

        assert_equal usable, AgeSh::ExecSession.resolve_path("agesh-twice", "#{blocked}:#{good}")
      end
    end

    it "returns nil for a name missing from the supplied PATH" do
      with_temp_dir do |dir|
        assert_nil AgeSh::ExecSession.resolve_path("agesh-fake-command", "/usr/bin:#{dir}")
      end
    end

    it "does not pick a directory or a relative PATH entry" do
      with_temp_dir do |dir|
        Dir.mkdir_p(File.join(dir, "agesh-a-directory"))

        assert_nil AgeSh::ExecSession.resolve_path("agesh-a-directory", dir)
        assert_nil AgeSh::ExecSession.resolve_path("agesh-a-directory", ".")
      end
    end
  end
end

private def with_temp_dir(&)
  dir = File.join(Dir.tempdir, "agesh-resolve-#{Random.rand(1_000_000)}")
  Dir.mkdir_p(dir)
  begin
    yield dir
  ensure
    remove_tree(dir)
  end
end

private def remove_tree(path : String) : Nil
  Dir.each_child(path) do |child|
    full = File.join(path, child)
    File.directory?(full) ? remove_tree(full) : File.delete(full)
  end
  Dir.delete(path)
end
