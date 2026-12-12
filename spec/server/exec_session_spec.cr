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

  it "uses a fixed PATH, never the client's or the server's" do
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

  describe ".exec_candidates" do
    it "passes a path containing a separator through untouched" do
      ["/bin/sh", "./tool", "../tool", "/nonexistent/tool"].each do |program|
        assert_equal [program], AgeSh::ExecSession.exec_candidates(program, "/usr/bin")
      end
    end

    it "joins a bare name to the absolute PATH entries only" do
      assert_equal ["/a/tool", "/b/tool"], AgeSh::ExecSession.exec_candidates("tool", "/a:.::rel:/b")
    end
  end

  describe ".command_exists?" do
    it "wants a regular file with an execute bit" do
      with_temp_dir do |dir|
        Dir.mkdir_p(File.join(dir, "agesh-a-directory"))
        File.write(File.join(dir, "agesh-plain"), "")
        File.chmod(File.join(dir, "agesh-plain"), 0o644)

        refute AgeSh::ExecSession.command_exists?("agesh-a-directory", dir)
        refute AgeSh::ExecSession.command_exists?("agesh-plain", dir)
        refute AgeSh::ExecSession.command_exists?("agesh-missing", dir)
        assert AgeSh::ExecSession.command_exists?("sh", "#{dir}:/bin")
      end
    end
  end

  describe "program lookup in the child" do
    it "runs a relative path from the user's home" do
      with_temp_dir do |home|
        write_script(File.join(home, "agesh-tool"), "echo home-copy")

        code, output, _ = run_exec(["./agesh-tool"], home)
        assert_equal 0, code
        assert_equal "home-copy\n", output
      end
    end

    it "answers 127 alike for a missing path, an unreachable one and a missing name" do
      with_temp_dir do |dir|
        secret = File.join(dir, "secret")
        Dir.mkdir_p(secret)
        write_script(File.join(secret, "present"), "exit 0")
        File.chmod(secret, 0o000)
        begin
          programs = ["#{dir}/absent", "agesh-definitely-not-a-tool"]
          # Root enters any directory, so only an ordinary user can see this one.
          programs += ["#{secret}/present", "#{secret}/absent"] unless LibC.geteuid == 0
          programs.each do |program|
            code, _, errors = run_exec([program], dir)
            assert_equal 127, code
            assert_equal "agesh: #{program}: command not found or not executable\n", errors
          end
        ensure
          File.chmod(secret, 0o700)
        end
      end
    end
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

private def run_exec(argv : Array(String), home : String) : {Int32, String, String}
  info = AgeSh::UserInfo.new("agesh-exec", LibC.getuid, LibC.getgid, home, "/bin/sh")
  child = AgeSh::ExecSession.spawn_with_pipes(argv, info)
  IO::FileDescriptor.new(child.stdin_fd).close
  stdout_io = IO::FileDescriptor.new(child.stdout_fd)
  stderr_io = IO::FileDescriptor.new(child.stderr_fd)
  begin
    output = stdout_io.gets_to_end
    errors = stderr_io.gets_to_end
    {AgeSh::UserSession.exit_code(AgeSh::UserSession.wait(child.child_pid)), output, errors}
  ensure
    stdout_io.close
    stderr_io.close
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

describe "AgeSh::ExecSession.log_summary" do
  it "names the program and counts the arguments without showing them" do
    summary = AgeSh::ExecSession.log_summary(["mysql\n", "--password=hunter2", "db"])

    assert_equal "cmd=mysql? args=2", summary
  end
end
