require "file_utils"
require "../support/minitest_helper"

private def with_dir(&block : String ->) : Nil
  dir = File.tempname("agesh-config-spec")
  Dir.mkdir_p(dir, mode: 0o755)
  begin
    block.call(dir)
  ensure
    FileUtils.rm_rf(dir)
  end
end

# Writes `contents` as a config file (0644) in a fresh directory and yields its path.
private def with_config(contents : String, &block : String ->) : Nil
  with_dir do |dir|
    path = File.join(dir, "agesh-server.toml")
    File.write(path, contents)
    File.chmod(path, 0o644)
    block.call(path)
  end
end

private def parse_command(*args : String) : AgeSh::Server::ArgParser::Command
  AgeSh::Server::ArgParser.parse_command(args.to_a)
end

private def refused(contents : String, &block : String ->) : Nil
  with_config(contents) do |path|
    message = begin
      AgeSh::Server::ArgParser.parse(["-c", path])
      raise "the config file was accepted: #{contents.inspect}"
    rescue ex : AgeSh::Server::ConfigError
      ex.message.to_s
    end
    raise "#{message.inspect} does not name #{path}" unless message.includes?(path)
    block.call(message)
  end
end

private SAMPLE_PATH = File.join(__DIR__, "..", "..", "agesh-server.toml.example")

describe AgeSh::Server::ConfigFile do
  describe "keys" do
    it "sets the bind address" do
      with_config(%(bind = "127.0.0.1"\n)) do |path|
        assert_equal "127.0.0.1", AgeSh::Server::ArgParser.parse(["-c", path]).bind_address
      end
    end

    it "sets ipv6 and then binds ::" do
      with_config("ipv6 = true\n") do |path|
        config = AgeSh::Server::ArgParser.parse(["-c", path])
        assert config.ipv6?
        assert_equal "::", config.bind_address
      end
    end

    it "sets the port" do
      with_config("port = 2299\n") do |path|
        assert_equal 2299, AgeSh::Server::ArgParser.parse(["-c", path]).port
      end
    end

    it "sets the host key, expanding a leading ~/" do
      with_config(%(host_key = "/etc/agesh/host_key"\n)) do |path|
        assert_equal "/etc/agesh/host_key", AgeSh::Server::ArgParser.parse(["-c", path]).host_key_path
      end
      with_config(%(host_key = "~/.age/other"\n)) do |path|
        assert_equal File.expand_path("~/.age/other", home: true), AgeSh::Server::ArgParser.parse(["-c", path]).host_key_path
      end
    end

    it "sets the four lists" do
      with_config(<<-TOML) do |path|
        allow_users = ["alice", "bob"]
        allow_groups = ["staff"]
        deny_users = ["mallory"]
        deny_groups = ["guests", "kids"]
        TOML
        access = AgeSh::Server::ArgParser.parse(["-c", path]).access
        assert_equal ["alice", "bob"], access.allow_users
        assert_equal ["staff"], access.allow_groups
        assert_equal ["mallory"], access.deny_users
        assert_equal ["guests", "kids"], access.deny_groups
      end
    end

    it "refuses root with root_login = false" do
      with_config("root_login = false\n") do |path|
        refute AgeSh::Server::ArgParser.parse(["-c", path]).access.permit_root?
      end
      with_config("root_login = true\n") do |path|
        assert AgeSh::Server::ArgParser.parse(["-c", path]).access.permit_root?
      end
    end

    it "refuses locked accounts with locked_logins = false" do
      with_config("locked_logins = false\n") do |path|
        refute AgeSh::Server::ArgParser.parse(["-c", path]).access.permit_locked?
      end
      with_config("locked_logins = true\n") do |path|
        assert AgeSh::Server::ArgParser.parse(["-c", path]).access.permit_locked?
      end
    end

    it "does not let a flag undo locked_logins = false, and notes the override" do
      with_config("locked_logins = false\n") do |path|
        refute AgeSh::Server::ArgParser.parse(["-c", path, "--no-locked-logins"]).access.permit_locked?
        assert_empty parse_command("-c", path, "--no-locked-logins").overrides
      end
      with_config("locked_logins = true\n") do |path|
        command = parse_command("-c", path, "--no-locked-logins")
        refute command.config.access.permit_locked?
        assert_equal ["--no-locked-logins overrides locked_logins = true from #{path}"], command.overrides
      end
    end

    it "accepts every key together, comments and tabs" do
      with_config(<<-TOML) do |path|
        # a comment
        bind = "::1"   # trailing
        ipv6 = true
        port = 2300
        host_key = "/tmp/k"
        allow_users = [
          "a",
          "b",
        ]
        allow_groups = ["staff"]
        deny_users = ["mallory"]
        deny_groups = ["nogroup"]
        root_login = false
        locked_logins = false
        source_ipv6_prefix = 56
        TOML
        config = AgeSh::Server::ArgParser.parse(["-c", path])
        assert_equal "::1", config.bind_address
        assert_equal 2300, config.port
        assert_equal 56, config.source_ipv6_prefix
        assert_equal ["a", "b"], config.access.allow_users
        assert_equal ["staff"], config.access.allow_groups
        assert_equal ["mallory"], config.access.deny_users
        assert_equal ["nogroup"], config.access.deny_groups
        refute config.access.permit_root?
        refute config.access.permit_locked?
      end
    end

    it "treats an empty file as the defaults" do
      with_config("") do |path|
        file = AgeSh::Server::ArgParser.parse(["-c", path])
        none = AgeSh::Server::ArgParser.parse([] of String)
        assert_equal none.bind_address, file.bind_address
        assert_equal none.port, file.port
        assert_equal none.host_key_path, file.host_key_path
      end
    end
  end

  describe "precedence" do
    it "lets flags override the file's scalars" do
      with_config(%(bind = "10.0.0.1"\nport = 2300\nhost_key = "/tmp/file_key"\n)) do |path|
        config = AgeSh::Server::ArgParser.parse(["-c", path, "-b", "127.0.0.1", "-p", "2400", "-k", "/tmp/flag_key"])
        assert_equal "127.0.0.1", config.bind_address
        assert_equal 2400, config.port
        assert_equal "/tmp/flag_key", config.host_key_path
      end
    end

    it "notes each flag that overrides a different value from the file" do
      contents = %(bind = "10.0.0.1"\nport = 2300\nhost_key = "/tmp/file_key"\nipv6 = false\n) +
                 %(root_login = true\nallow_users = ["alice"]\ndeny_groups = ["staff"]\n)
      with_config(contents) do |path|
        command = parse_command("-c", path, "-b", "127.0.0.1", "-p", "2400", "-k", "/tmp/flag_key",
          "--ipv6", "--no-root-login", "--allow-users", "bob,carol")
        assert_equal [
          %(--bind 127.0.0.1 overrides bind = "10.0.0.1" from #{path}),
          %(--port 2400 overrides port = 2300 from #{path}),
          %(--host-key /tmp/flag_key overrides host_key = "/tmp/file_key" from #{path}),
          %(--ipv6 overrides ipv6 = false from #{path}),
          %(--no-root-login overrides root_login = true from #{path}),
          %(--allow-users bob,carol overrides allow_users = ["alice"] from #{path}),
        ], command.overrides
      end
    end

    it "notes nothing when a flag repeats the file's value or the file leaves the key out" do
      with_config(%(port = 2300\nipv6 = true\nroot_login = false\nallow_users = ["alice"]\n)) do |path|
        command = parse_command("-c", path, "-p", "2300", "--ipv6", "--no-root-login",
          "--allow-users", "alice", "-b", "127.0.0.1", "--deny-users", "mallory")
        assert_empty command.overrides
      end
      assert_empty parse_command("-p", "2400").overrides
    end

    it "lets a bare-- bind address override the file's" do
      with_config(%(bind = "10.0.0.1"\n)) do |path|
        assert_equal "-weird", AgeSh::Server::ArgParser.parse(["-c", path, "--", "-weird"]).bind_address
      end
    end

    it "keeps the file's values for settings no flag names" do
      with_config(%(port = 2300\nallow_users = ["alice"]\n)) do |path|
        config = AgeSh::Server::ArgParser.parse(["-c", path, "-b", "127.0.0.1"])
        assert_equal 2300, config.port
        assert_equal ["alice"], config.access.allow_users
      end
    end

    it "replaces a file list with the list flag, and repeats of the flag add up" do
      with_config(%(allow_users = ["alice"]\ndeny_users = ["mallory"]\n)) do |path|
        access = AgeSh::Server::ArgParser.parse(["-c", path, "--allow-users", "bob", "--allow-users", "carol"]).access
        assert_equal ["bob", "carol"], access.allow_users
        assert_equal ["mallory"], access.deny_users
      end
    end

    it "does not let a flag turn off what the file turns on" do
      with_config("ipv6 = true\nroot_login = false\n") do |path|
        config = AgeSh::Server::ArgParser.parse(["-c", path, "--ipv6"])
        assert config.ipv6?
        refute config.access.permit_root?
      end
    end

    it "turns on with a flag what the file leaves off" do
      with_config("ipv6 = false\nroot_login = true\n") do |path|
        config = AgeSh::Server::ArgParser.parse(["-c", path, "--ipv6", "--no-root-login"])
        assert config.ipv6?
        assert_equal "::", config.bind_address
        refute config.access.permit_root?
      end
    end

    it "applies the IPv6 bind rule to the merged settings" do
      with_config(%(bind = "::1"\n)) do |path|
        ex = assert_raises(AgeSh::Server::ConfigError) { AgeSh::Server::ArgParser.parse(["-c", path]) }
        assert_includes ex.message.to_s, %(#{path}:1: key "bind": ::1 is an IPv6 address)
        # From a flag it is still a command-line error, which prints the help.
        assert_raises(AgeSh::UsageError) { AgeSh::Server::ArgParser.parse(["-c", path, "-b", "::1"]) }
        assert_equal "::1", AgeSh::Server::ArgParser.parse(["-c", path, "--ipv6"]).bind_address
      end
      with_config("ipv6 = true\n") do |path|
        assert_equal "::1", AgeSh::Server::ArgParser.parse(["-c", path, "-b", "::1"]).bind_address
      end
    end

    it "reads no file without -c" do
      assert_equal 2202, AgeSh::Server::ArgParser.parse([] of String).port
    end

    it "refuses -c twice or without a value" do
      assert_raises(AgeSh::UsageError) { parse_command("-c") }
      assert_raises(AgeSh::UsageError) { parse_command("-c", "/a", "--config", "/b") }
    end
  end

  describe "errors" do
    it "refuses an unknown key, naming the key and line" do
      refused("port = 2300\ndeny_user = [\"x\"]\n") do |message|
        assert_includes message, ":2:"
        assert_includes message, "deny_user"
        assert_includes message, "unknown key"
      end
    end

    it "reports every bad key and value, one per line" do
      contents = "port = 2300\ndeny_user = [\"bob\"]\nport2 = 1\nbind = 5\nroot_login = 1\nallow_users = [\"a b\"]\n"
      with_config(contents) do |path|
        ex = assert_raises(AgeSh::Server::ConfigError) { AgeSh::Server::ArgParser.parse(["-c", path]) }
        assert_equal 5, ex.errors.size
        assert_equal ex.errors.join('\n'), ex.message
        ex.errors.each { |line| assert_includes line, path }
        assert_match(/:2: key "deny_user": unknown key/, ex.errors[0])
        assert_match(/:3: key "port2": unknown key/, ex.errors[1])
        assert_match(/:4: key "bind": must be a string/, ex.errors[2])
        assert_match(/:5: key "root_login"/, ex.errors[3])
        assert_match(/:6: key "allow_users"/, ex.errors[4])
      end
    end

    it "still stops at a TOML syntax error" do
      with_config("bogus = 1\nport = = 2\n") do |path|
        ex = assert_raises(AgeSh::Server::ConfigError) { AgeSh::Server::ArgParser.parse(["-c", path]) }
        assert_equal 1, ex.errors.size
        assert_includes ex.message.to_s, ":2:"
      end
    end

    it "refuses an unknown table" do
      refused("[extra]\nx = 1\n") { |message| assert_includes message, "extra" }
    end

    it "refuses a wrong type for each key" do
      {
        %(port = "2202"),
        "port = 2.5",
        %(bind = 5),
        %(host_key = true),
        %(ipv6 = "yes"),
        %(root_login = 1),
        %(locked_logins = 1),
        %(source_ipv6_prefix = "48"),
        %(allow_users = "alice"),
        %(deny_groups = [1, 2]),
        %(deny_users = {a = 1}),
        %(allow_groups = [["a"]]),
      }.each do |line|
        refused(line + "\n") do |message|
          assert_includes message, ":1:"
          assert_match(/must be/, message)
        end
      end
    end

    it "refuses invalid values" do
      {"port = 0", "port = 65536", "port = -1", %(bind = ""), %(host_key = ""),
       "source_ipv6_prefix = 0", "source_ipv6_prefix = 3", "source_ipv6_prefix = 128",
       "source_ipv6_prefix = 129",
       %(allow_users = [""]), %(allow_users = ["a,b"]), %(deny_users = ["a b"]),
       %(deny_groups = ["a\\nb"]),
       %(allow_users = []), %(allow_groups = []), %(deny_users = []),
       %(deny_groups = [])}.each do |line|
        refused(line + "\n") { |message| assert_includes message, ":1:" }
      end
    end

    it "refuses an empty allow list rather than allowing everyone" do
      refused("allow_users = []\n") { |message| assert_match(/must not be empty/, message) }
      refused("allow_groups = []\n") { |message| assert_match(/must not be empty/, message) }
    end

    it "refuses malformed TOML, naming the line" do
      refused("port = 1\nport = = 2\n") { |message| assert_includes message, ":2:" }
      refused("port = 1\nport = 2\n") { |message| assert_includes message, "duplicated" }
      refused("allow_users = [\"a\"\n") { |_| }
      refused("bind = \"unterminated\n") { |_| }
      refused("port = 99999999999999999999999\n") { |_| }
    end

    it "refuses invalid UTF-8 and deep nesting" do
      refused(String.new(Bytes[0x70, 0x3d, 0xff, 0xfe])) { |_| }
      refused("x = " + "[" * 5000) { |message| assert_includes message, "nested" }
      refused("x = " + "{a=" * 5000) { |message| assert_includes message, "nested" }
    end

    it "names a file that does not exist" do
      error = assert_raises(AgeSh::Server::ConfigError) { AgeSh::Server::ArgParser.parse(["-c", "/nonexistent/agesh.toml"]) }
      assert_includes error.message.to_s, "/nonexistent/agesh.toml"
    end
  end

  describe "file safety" do
    it "refuses a symbolic link" do
      with_config("port = 2300\n") do |path|
        link = path + ".link"
        File.symlink(path, link)
        error = assert_raises(AgeSh::Server::ConfigError) { AgeSh::Server::ConfigFile.load(link) }
        assert_includes error.message.to_s, "symbolic link"
      end
    end

    it "refuses a file that is not regular" do
      with_dir do |dir|
        error = assert_raises(AgeSh::Server::ConfigError) { AgeSh::Server::ConfigFile.load(dir) }
        assert_includes error.message.to_s, dir
      end
    end

    it "refuses a group or world writable file" do
      {0o664, 0o646, 0o666}.each do |mode|
        with_config("port = 2300\n") do |path|
          File.chmod(path, mode)
          error = assert_raises(AgeSh::Server::ConfigError) { AgeSh::Server::ConfigFile.load(path) }
          assert_includes error.message.to_s, "writable"
        end
      end
    end

    it "refuses a group or world writable directory" do
      with_config("port = 2300\n") do |path|
        File.chmod(File.dirname(path), 0o775)
        error = assert_raises(AgeSh::Server::ConfigError) { AgeSh::Server::ConfigFile.load(path) }
        assert_includes error.message.to_s, "writable"
      end
    end

    it "refuses a group or world writable directory above the config directory" do
      with_dir do |dir|
        inner = File.join(dir, "etc")
        Dir.mkdir(inner, 0o700)
        path = File.join(inner, "agesh-server.toml")
        File.write(path, "port = 2300\n")
        File.chmod(path, 0o644)
        File.chmod(dir, 0o775)

        error = assert_raises(AgeSh::Server::ConfigError) { AgeSh::Server::ConfigFile.load(path) }
        assert_includes error.message.to_s, "writable"
      end
    end

    it "refuses a file owned by someone else" do
      skip "root owns the file and is trusted" if LibC.geteuid == 0
      with_config("port = 2300\n") do |path|
        other = LibC.geteuid.to_i32 + 1
        error = assert_raises(AgeSh::Server::ConfigError) { AgeSh::Server::ConfigFile.load(path, other) }
        assert_includes error.message.to_s, "owned by uid"
      end
    end

    it "refuses an oversized file" do
      with_config("# " + "x" * AgeSh::Server::ConfigFile::MAX_FILE_BYTES + "\n") do |path|
        error = assert_raises(AgeSh::Server::ConfigError) { AgeSh::Server::ConfigFile.load(path) }
        assert_includes error.message.to_s, "larger than"
      end
    end

    it "accepts a file at the cap" do
      padding = "#" * (AgeSh::Server::ConfigFile::MAX_FILE_BYTES - 11)
      with_config("port = 2300\n" + padding[0, AgeSh::Server::ConfigFile::MAX_FILE_BYTES - 12]) do |path|
        assert_equal 2300, AgeSh::Server::ConfigFile.load(path).port
      end
    end
  end

  describe "check mode" do
    it "is requested by -t and --check-config" do
      assert parse_command("-t").check_only
      assert parse_command("--check-config").check_only
      refute AgeSh::Server::ArgParser.parse_command([] of String).check_only
    end

    it "hands over the override notes before the merged settings fail" do
      with_config(%(bind = "::1"\nport = 2300\n)) do |path|
        notes = [] of String
        assert_raises(AgeSh::Server::ConfigError) do
          AgeSh::Server::ArgParser.parse_command(["-c", path, "-p", "2400", "-t"], ->(line : String) { notes << line; nil })
        end
        assert_equal 1, notes.size
        assert_match(/--port 2400 overrides port = 2300/, notes[0])
      end
    end

    it "validates the file and the flags" do
      with_config("port = 2300\n") do |path|
        command = parse_command("-c", path, "-t")
        assert command.check_only
        assert_equal 2300, command.config.port
      end
      with_config("bogus = 1\n") do |path|
        assert_raises(AgeSh::Server::ConfigError) { parse_command("-c", path, "-t") }
      end
      assert_raises(AgeSh::UsageError) { parse_command("-t", "-p", "0") }
    end

    it "exits 0 for a valid config and 1 for each error, without binding" do
      skip "no crystal compiler" unless Process.find_executable("crystal")
      with_dir do |dir|
        server = File.join(dir, "agesh-server")
        root = File.expand_path(File.join(__DIR__, "..", ".."))
        build = Process.run("crystal", ["build", File.join(root, "src/cli/server.cr"), "-o", server],
          output: Process::Redirect::Close, error: Process::Redirect::Pipe)
        skip "cannot build the server here" unless build.success?

        good = File.join(dir, "good.toml")
        File.write(good, "port = 2300\nallow_users = [\"alice\"]\n")
        File.chmod(good, 0o644)
        bad = File.join(dir, "bad.toml")
        File.write(bad, "deny_user = [\"alice\"]\n")
        File.chmod(bad, 0o644)

        # The default host key path is under HOME, which needs a safe .age.
        home = File.join(dir, "home")
        Dir.mkdir_p(File.join(home, ".age"), 0o700)
        File.chmod(File.join(home, ".age"), 0o700)
        env = {"HOME" => home}

        v6 = File.join(dir, "v6.toml")
        File.write(v6, "port = 2300\nbind = \"::1\"\nbogus = 1\nport2 = 2\n")
        File.chmod(v6, 0o644)
        v6only = File.join(dir, "v6only.toml")
        File.write(v6only, "port = 2300\nbind = \"::1\"\n")
        File.chmod(v6only, 0o644)

        run = ->(args : Array(String)) do
          err = IO::Memory.new
          status = Process.run(server, args, env: env, output: Process::Redirect::Close, error: err)
          {status.exit_code, err.to_s}
        end

        status_code, err = run.call(["-c", v6, "-t"])
        assert_equal 1, status_code
        assert_equal 2, err.lines.size, err
        assert_includes err, %(v6.toml:3: key "bogus")
        assert_includes err, %(v6.toml:4: key "port2")

        status_code, err = run.call(["-c", v6only, "-t", "-p", "2400"])
        assert_equal 1, status_code
        assert_includes err, %(v6only.toml:2: key "bind": ::1 is an IPv6 address)
        refute_includes err, "Usage:"
        assert_includes err, "--port 2400 overrides port = 2300"

        status_code, err = run.call(["-t", "-b", "::1"])
        assert_equal 1, status_code
        assert_includes err, "Usage:"

        # The host key path is checked, and nothing is created.
        keydir = File.join(dir, "keys")
        Dir.mkdir(keydir, 0o700)
        File.chmod(keydir, 0o700)
        assert_equal 0, run.call(["-t", "-k", File.join(keydir, "host_key")])[0]
        status_code, err = run.call(["-t", "-k", File.join(dir, "nodir", "host_key")])
        assert_equal 1, status_code
        assert_includes err, "does not exist"
        Dir.mkdir(File.join(dir, "open"), 0o777)
        File.chmod(File.join(dir, "open"), 0o777)
        assert_equal 1, run.call(["-t", "-k", File.join(dir, "open", "host_key")])[0]
        key = File.join(keydir, "host_key")
        File.write(key, "x\n")
        File.chmod(key, 0o644)
        assert_equal 1, run.call(["-t", "-k", key])[0]
        File.chmod(key, 0o600)
        assert_equal 0, run.call(["-t", "-k", key])[0]
        assert_equal ["host_key"], Dir.children(keydir)
        assert_equal 0o600, File.info(key).permissions.value
        refute File.exists?(File.join(dir, "nodir"))

        {
          {["-c", good, "--check-config"], 0},
          {["-c", good, "-t", "-p", "2400"], 0},
          {["-c", bad, "-t"], 1},
          {["-c", File.join(dir, "missing.toml"), "-t"], 1},
          {["-c", good, "-t", "-p", "0"], 1},
          {["-t", "--bogus"], 1},
        }.each do |args, code|
          status = Process.run(server, args, env: env, output: Process::Redirect::Close, error: Process::Redirect::Close)
          assert_equal code, status.exit_code, "agesh-server #{args.join(' ')}"
        end
      end
    end
  end

  describe "the sample file" do
    it "is a config file that changes nothing" do
      sample = File.read(SAMPLE_PATH)
      with_config(sample) do |path|
        settings = AgeSh::Server::ConfigFile.load(path)
        assert_nil settings.port
        assert_nil settings.bind
      end
    end

    it "is the defaults when every key is uncommented" do
      lines = File.read(SAMPLE_PATH).lines
      keys = lines.select(&.matches?(/^#[a-z0-9_]+ = /))
      assert_equal AgeSh::Server::ConfigFile::KEYS.sort, keys.map { |line| line[1..].split(' ', 2)[0] }.sort!

      # The name lists have no empty default to uncomment: the sample shows
      # example names and an empty list is refused, so uncommenting them
      # changes the policy. Only the scalar keys are compared with the
      # defaults here.
      lists = %w[allow_users allow_groups deny_users deny_groups]
      scalars = keys.reject { |line| lists.includes?(line[1..].split(' ', 2)[0]) }
      with_config(scalars.map { |line| line[1..] }.join("\n") + "\n") do |path|
        file = AgeSh::Server::ArgParser.parse(["-c", path])
        none = AgeSh::Server::ArgParser.parse([] of String)
        assert_equal none.bind_address, file.bind_address
        assert_equal none.port, file.port
        assert_equal none.host_key_path, file.host_key_path
        assert_equal none.ipv6?, file.ipv6?
        assert_equal none.access.permit_root?, file.access.permit_root?
        assert_equal none.access.permit_locked?, file.access.permit_locked?
      end

      with_config(keys.map { |line| line[1..] }.join("\n") + "\n") do |path|
        file = AgeSh::Server::ArgParser.parse(["-c", path])
        refute file.access.allow_users.empty?, "allow_users"
        refute file.access.allow_groups.empty?, "allow_groups"
        refute file.access.deny_users.empty?, "deny_users"
        refute file.access.deny_groups.empty?, "deny_groups"
      end
    end
  end

  describe "fuzzing" do
    it "raises only AgeSh::Error for random and truncated input" do
      rng = Random.new(0x61676573685f6366_u64)
      # The Mica regex engine has no lookahead, so the '#' is matched with its name
      # and put back: the same text as a lookahead would leave.
      sample = File.read(SAMPLE_PATH).gsub(/^#([a-z0-9_]+ = )/m, "\\1")
      inputs = [] of String
      (0..sample.bytesize).step(7) { |cut| inputs << String.new(sample.to_slice[0, cut]) }
      300.times do
        bytes = sample.to_slice.dup
        rng.rand(1..8).times { bytes[rng.rand(bytes.size)] = rng.rand(256).to_u8! }
        inputs << String.new(bytes)
      end
      300.times { inputs << String.new(Bytes.new(rng.rand(0..400)) { rng.rand(256).to_u8! }) }
      alphabet = "[]{}=\"'.,#\n\\ 0123456789_-+:TZ truefalseinfnan".chars
      300.times { inputs << String.build { |io| rng.rand(0..200).times { io << alphabet.sample(rng) } } }

      inputs.each do |input|
        AgeSh::Server::ConfigFile.parse(input, "fuzz.toml")
      rescue AgeSh::Error
      rescue ex
        flunk "#{ex.class}: #{ex.message} for #{input.inspect}"
      end
    end
  end
end
