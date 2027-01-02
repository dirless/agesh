require "../support/minitest_helper"

# A well-formed age1pq recipient for the given seed byte. The server only
# checks the encoding and the size, so the bytes need not be a real key.
private def age_recipient(seed : UInt8) : String
  Age::Bech32.encode(AgeSh::Crypto::PQKey::PUBLIC_HRP, Bytes.new(AgeSh::Crypto::PQKey::PUBLIC_KEY_SIZE, seed))
end

# The uid the spec's own files are owned by, standing in for the account the
# session would run as.
private def spec_uid : LibC::UidT
  LibC.getuid
end

# Runs the block with the path of a file holding `contents`, standing in for
# ~/.age/authorized_keys in a home directory it also creates. The modes are set
# explicitly because the umask would otherwise decide whether the file passes
# its own StrictModes check. Removes the tree afterwards.
private def with_authorized_keys(contents : String, &)
  home = File.join(Dir.tempdir, "agesh-authorized-keys-#{Random.rand(1_000_000)}")
  dir = File.join(home, ".age")
  Dir.mkdir(home, 0o700)
  Dir.mkdir(dir, 0o700)
  path = File.join(dir, "authorized_keys")
  File.write(path, contents)
  File.chmod(path, 0o600)
  begin
    yield path
  ensure
    File.delete(path)
    Dir.delete(dir)
    Dir.delete(home)
  end
end

# Runs the block with a synthetic tree standing in for a home under a parent
# the block can alter: `base` is a directory the block chmods or chowns to
# exercise the checks on the directories above the home, `home` a home
# directory inside it with an `.age` directory, and `path` the key file in
# that `.age`, which the block writes itself. Restores what it changed and
# removes the tree afterwards.
private def with_ancestor_tree(&)
  seed = Random.rand(1_000_000)
  base = File.join(Dir.tempdir, "agesh-ak-anc-#{seed}")
  home = File.join(base, "home")
  dir = File.join(home, ".age")
  path = File.join(dir, "authorized_keys")
  Dir.mkdir(base, 0o755)
  Dir.mkdir(home, 0o700)
  Dir.mkdir(dir, 0o700)
  begin
    yield base, home, path
  ensure
    File.chmod(home, 0o700)
    File.chmod(dir, 0o700)
    File.chmod(base, 0o755)
    File.delete(path) if File.exists?(path)
    Dir.delete(dir)
    Dir.delete(home)
    Dir.delete(base)
  end
end

# Comment lines without end, as a file still being appended to would look.
private class EndlessIO < IO
  getter served = 0

  def read(slice : Bytes) : Int32
    slice.fill('\n'.ord.to_u8)
    @served += slice.size
    slice.size
  end

  def write(slice : Bytes) : Nil
    raise IO::Error.new("read only")
  end
end

describe AgeSh::AuthorizedKeys do
  it "authorizes a key written exactly as it was sent" do
    key = age_recipient(0_u8)
    with_authorized_keys("#{key}\n") do |path|
      assert AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
    end
  end

  it "authorizes the same key written in upper case" do
    key = age_recipient(0_u8)
    with_authorized_keys("#{key.upcase}\n") do |path|
      assert AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
    end
  end

  it "does not authorize a different key" do
    with_authorized_keys("#{age_recipient(1_u8)}\n") do |path|
      refute AgeSh::AuthorizedKeys.authorized?(path, age_recipient(0_u8), spec_uid)
    end
  end

  it "skips comments, blank lines and inline comments" do
    key = age_recipient(0_u8)
    contents = "# operator keys\n\n   \n#{key}   # laptop\n"
    with_authorized_keys(contents) do |path|
      assert AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
    end
  end

  it "returns false when the file does not exist" do
    path = File.join(Dir.tempdir, "agesh-authorized-keys-absent-#{Random.rand(1_000_000)}")
    refute AgeSh::AuthorizedKeys.authorized?(path, age_recipient(0_u8), spec_uid)
  end

  it "refuses a relative key path instead of resolving it against the working directory" do
    # A passwd home of "." or "work" joins to a relative key path, which the
    # walk would resolve from the server's cwd: a server started from /root
    # would read /root/.age/authorized_keys for that account.
    key = age_recipient(0_u8)
    parent = File.join(Dir.tempdir, "agesh-relative-home-#{Random.rand(1_000_000)}")
    home = File.join(parent, "work")
    dir = File.join(home, ".age")
    path = File.join(dir, "authorized_keys")
    Dir.mkdir(parent, 0o700)
    Dir.mkdir(home, 0o700)
    Dir.mkdir(dir, 0o700)
    File.write(path, "#{key}\n")
    File.chmod(path, 0o600)

    previous = Dir.current
    begin
      Dir.cd(parent) do
        # The tree would satisfy every check if it were named absolutely;
        # reached by a relative path it must be refused outright.
        refute AgeSh::AuthorizedKeys.authorized?("work/.age/authorized_keys", key, spec_uid)
        assert AgeSh::AuthorizedKeys.insecure_path_reason("work/.age/authorized_keys", spec_uid)
      end
      assert_equal previous, Dir.current
    ensure
      File.delete(path)
      Dir.delete(dir)
      Dir.delete(home)
      Dir.delete(parent)
    end
  end

  it "refuses a relative path that names nothing as readily as one that does" do
    # The refusal is the path's own, not a consequence of what it names: an
    # absent relative path is refused with a reason too, not treated as a
    # home that is simply not there.
    refute AgeSh::AuthorizedKeys.authorized?("work/.age/authorized_keys", age_recipient(0_u8), spec_uid)
    assert AgeSh::AuthorizedKeys.insecure_path_reason("work/.age/authorized_keys", spec_uid)
  end

  it "returns false instead of raising on a malformed key line" do
    contents = "not-a-key\nage1zzzz\nage1\nage1pq1zzzz\n#\n"
    with_authorized_keys(contents) do |path|
      refute AgeSh::AuthorizedKeys.authorized?(path, age_recipient(0_u8), spec_uid)
    end
  end

  it "refuses contents that are not valid UTF-8" do
    # The file is read as text, and a line the parser cannot decode must not
    # slip past the key comparison: the contents are refused outright.
    key = age_recipient(0_u8)
    with_authorized_keys("#{key}\n") do |path|
      File.open(path, "w") do |io|
        io.print(key)
        io.write(Bytes[0xff, 0x0a])
      end
      refute AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
      reason = AgeSh::AuthorizedKeys.insecure_path_reason(path, spec_uid)
      assert reason
      assert_includes reason, "UTF-8"
    end
  end

  it "refuses contents that are not valid UTF-8 through read_capped" do
    contents, reason = AgeSh::AuthorizedKeys.read_capped("bad-utf8", IO::Memory.new(Bytes[0xff, 0x0a]))
    assert_nil contents
    assert reason
    assert_includes reason, "UTF-8"
  end

  it "authorizes the key in upper case with an inline comment" do
    key = age_recipient(0_u8)
    with_authorized_keys("#{key.upcase} # laptop\n") do |path|
      assert AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
    end
  end

  it "never matches a classical key, not even the one the client sent" do
    classical = spec_classical_public_key
    with_authorized_keys("#{classical}\n#{classical.upcase}\n") do |path|
      refute AgeSh::AuthorizedKeys.authorized?(path, classical, spec_uid)
      refute AgeSh::AuthorizedKeys.authorized?(path, age_recipient(0_u8), spec_uid)
    end
  end

  it "validates a line before comparing, so a bad line never matches the string it spells" do
    bad = [
      Age::Bech32.encode("agex", Bytes.new(1216, 3_u8)),
      Age::Bech32.encode(AgeSh::Crypto::PQKey::PUBLIC_HRP, Bytes.new(1215, 3_u8)),
      Age::Bech32.encode(AgeSh::Crypto::PQKey::PUBLIC_HRP, Bytes.new(1217, 3_u8)),
      "age1pq1" + "q" * 2500,
      Age::Bech32.encode(AgeSh::Crypto::PQKey::PUBLIC_HRP, Bytes.new(1300, 3_u8)),
      age_recipient(3_u8)[0...-1] + "q",
    ]
    bad.each do |key|
      with_authorized_keys("#{key}\n") do |path|
        refute AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid), key[0, 20]
      end
    end
  end

  it "refuses a client key that is not a valid age1pq key even when the file is valid" do
    with_authorized_keys("#{age_recipient(0_u8)}\n") do |path|
      refute AgeSh::AuthorizedKeys.authorized?(path, spec_classical_public_key, spec_uid)
      refute AgeSh::AuthorizedKeys.authorized?(path, "age1pq1" + "q" * 2000, spec_uid)
    end
  end

  it "authorizes nobody with a line over 4096 bytes or a file over 256 KiB" do
    key = age_recipient(0_u8)
    with_authorized_keys("#{key} ##{"x" * 4096}\n") do |path|
      refute AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
    end
    with_authorized_keys("#{key}\n" + "# padding\n" * (30_000)) do |path|
      assert File.size(path) > 256 * 1024
      refute AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
    end
  end

  it "accepts a key with a long comment inside the line cap" do
    key = age_recipient(0_u8)
    with_authorized_keys("#{key} ##{"x" * 1000}\n") do |path|
      assert AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
    end
  end

  describe "StrictModes" do
    it "refuses a key file owned by another account than the one it is read for" do
      # The file belongs to this process, so the same file is authorized for its
      # own uid and refused for any other: ownership binds to the account the
      # session would run as, never to whoever owns the home directory.
      key = age_recipient(0_u8)
      with_authorized_keys("#{key}\n") do |path|
        assert AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
        refute AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid + 1)
        assert AgeSh::AuthorizedKeys.insecure_path_reason(path, spec_uid + 1)
      end
    end

    it "refuses a key file that the group can write" do
      key = age_recipient(0_u8)
      with_authorized_keys("#{key}\n") do |path|
        File.chmod(path, 0o620)
        refute AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
        assert AgeSh::AuthorizedKeys.insecure_path_reason(path, spec_uid)
      end
    end

    it "refuses a key file that everybody can write" do
      key = age_recipient(0_u8)
      with_authorized_keys("#{key}\n") do |path|
        File.chmod(path, 0o602)
        refute AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
      end
    end

    it "refuses a .age directory that the group can write" do
      key = age_recipient(0_u8)
      with_authorized_keys("#{key}\n") do |path|
        File.chmod(File.dirname(path), 0o770)
        refute AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
      end
    end

    it "refuses a sticky .age directory that everybody can write" do
      # The sticky exemption is for directories of the home walk, where it
      # makes /tmp work; the key file's own .age directory gets no exemption,
      # sticky or not.
      key = age_recipient(0_u8)
      with_authorized_keys("#{key}\n") do |path|
        File.chmod(File.dirname(path), 0o1777)
        refute AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
        assert AgeSh::AuthorizedKeys.insecure_path_reason(path, spec_uid)
      end
    end

    it "refuses a home directory that everybody can write" do
      key = age_recipient(0_u8)
      with_authorized_keys("#{key}\n") do |path|
        File.chmod(File.dirname(File.dirname(path)), 0o777)
        refute AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
      end
    end

    it "accepts a sticky world-writable home directory, like /tmp" do
      key = age_recipient(0_u8)
      with_authorized_keys("#{key}\n") do |path|
        File.chmod(File.dirname(File.dirname(path)), 0o1777)
        assert AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
      end
    end

    it "refuses a home directory owned by another account" do
      # The home is the root of the key file's path: whoever owns it can plant
      # a .age of their own there, so it must belong to the account the session
      # is for or to root. Changing an owner needs root.
      skip "needs root to own the home as another account" unless LibC.geteuid == 0
      key = age_recipient(0_u8)
      with_authorized_keys("#{key}\n") do |path|
        home = File.dirname(File.dirname(path))
        File.chown(home, 65534)
        begin
          assert AgeSh::AuthorizedKeys.insecure_path_reason(path, spec_uid)
          refute AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
        ensure
          File.chown(home, spec_uid)
        end
      end
    end

    it "says a key file that does not exist is not a permission problem" do
      path = File.join(Dir.tempdir, "agesh-authorized-keys-absent-#{Random.rand(1_000_000)}")
      assert_nil AgeSh::AuthorizedKeys.insecure_path_reason(path, spec_uid)
    end

    it "refuses a directory in place of the key file" do
      key = age_recipient(0_u8)
      home = File.join(Dir.tempdir, "agesh-authorized-keys-#{Random.rand(1_000_000)}")
      dir = File.join(home, ".age")
      path = File.join(dir, "authorized_keys")
      Dir.mkdir(home, 0o700)
      Dir.mkdir(dir, 0o700)
      Dir.mkdir(path, 0o700)

      begin
        refute AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
      ensure
        Dir.delete(path)
        Dir.delete(dir)
        Dir.delete(home)
      end
    end
  end

  describe "bounded, single-open reading" do
    it "refuses a symbolic link in place of the key file" do
      key = age_recipient(0_u8)
      with_authorized_keys("#{key}\n") do |path|
        target = "#{path}.real"
        File.rename(path, target)
        File.symlink(target, path)
        begin
          refute AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
          assert AgeSh::AuthorizedKeys.insecure_path_reason(path, spec_uid)
        ensure
          File.delete(path)
          File.rename(target, path)
        end
      end
    end

    it "refuses a .age directory that is a symlink, even when the target holds a valid key" do
      # The finding's attack: ~user/.age links to a directory elsewhere — root
      # owned when the suite runs as root — whose authorized_keys is valid, so
      # the link would hand the session over to whoever planted it. Linux
      # refuses it through the descriptor walk's O_NOFOLLOW; the non-Linux
      # fallback through its lstat check on the component.
      key = age_recipient(0_u8)
      with_authorized_keys("#{key}\n") do |path|
        home = File.dirname(File.dirname(path))
        dir = File.dirname(path)
        target = File.join(home, ".age-elsewhere")
        Dir.mkdir(target, 0o700)
        File.write(File.join(target, "authorized_keys"), "#{key}\n")
        File.chmod(File.join(target, "authorized_keys"), 0o600)
        File.rename(dir, "#{dir}-real")
        File.symlink(target, dir)
        begin
          refute AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
          assert AgeSh::AuthorizedKeys.insecure_path_reason(path, spec_uid)
        ensure
          File.delete(dir)
          File.rename("#{dir}-real", dir)
          File.delete(File.join(target, "authorized_keys"))
          Dir.delete(target)
        end
      end
    end

    it "refuses a home directory that is a symlink, even when the target holds a valid key" do
      # The finding's attack: the home entry under a writable parent is a link
      # to another directory whose authorized_keys is valid, so the walk would
      # read keys from somewhere other than the account's home. The home must be
      # a real directory, not a link, whatever it points at.
      key = age_recipient(0_u8)
      seed = Random.rand(1_000_000)
      home = File.join(Dir.tempdir, "agesh-ak-homelink-#{seed}")
      target = File.join(Dir.tempdir, "agesh-ak-hometarget-#{seed}")
      Dir.mkdir(target, 0o700)
      Dir.mkdir(File.join(target, ".age"), 0o700)
      File.write(File.join(target, ".age", "authorized_keys"), "#{key}\n")
      File.chmod(File.join(target, ".age", "authorized_keys"), 0o600)
      File.symlink(target, home)
      path = File.join(home, ".age", "authorized_keys")
      begin
        refute AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
        assert AgeSh::AuthorizedKeys.insecure_path_reason(path, spec_uid)
      ensure
        File.delete(home)
        File.delete(File.join(target, ".age", "authorized_keys"))
        Dir.delete(File.join(target, ".age"))
        Dir.delete(target)
      end
    end

    it "refuses a home directory that is a regular file" do
      # A home that is not a directory at all cannot hold the account's keys;
      # the walk refuses it with a logged reason rather than passing it off as a
      # quiet absence.
      key = age_recipient(0_u8)
      home = File.join(Dir.tempdir, "agesh-ak-homefile-#{Random.rand(1_000_000)}")
      File.write(home, "")
      File.chmod(home, 0o600)
      path = File.join(home, ".age", "authorized_keys")
      begin
        refute AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
        assert AgeSh::AuthorizedKeys.insecure_path_reason(path, spec_uid)
      ensure
        File.delete(home)
      end
    end

    it "refuses a FIFO without waiting for a writer" do
      key = age_recipient(0_u8)
      with_authorized_keys("") do |path|
        File.delete(path)
        assert_equal 0, LibC.mkfifo(path, 0o600)
        refute AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
        assert AgeSh::AuthorizedKeys.insecure_path_reason(path, spec_uid)
      end
    end

    it "accepts a file exactly at the size cap and refuses one byte more" do
      key = age_recipient(0_u8)
      head = "#{key}\n"
      filler = "#\n" * (((256 * 1024) - head.bytesize) // 2)
      contents = head + filler
      contents += "\n" * ((256 * 1024) - contents.bytesize)
      with_authorized_keys(contents) do |path|
        assert AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
        File.write(path, "#{contents}\n")
        refute AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
        assert AgeSh::AuthorizedKeys.insecure_path_reason(path, spec_uid)
      end
    end

    it "stops reading a source that never ends, whatever size it reported" do
      endless = EndlessIO.new
      contents, reason = AgeSh::AuthorizedKeys.read_capped("endless", endless)
      assert_nil contents
      assert reason
      assert endless.served <= 2 * AgeSh::AuthorizedKeys::MAX_FILE_BYTES
    end

    it "accepts a line exactly at the length cap and refuses the file for a longer one" do
      key = age_recipient(0_u8)
      comment = "#" + "x" * 4095
      with_authorized_keys("#{comment}\r\n#{key}\n") do |path|
        assert AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
        File.write(path, "#{key}\n#{comment}x\n")
        refute AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
        assert AgeSh::AuthorizedKeys.insecure_path_reason(path, spec_uid)
      end
    end
  end

  describe "ancestors above the home" do
    it "refuses a home reached through a symbolic link above it, even when the target holds a valid key" do
      # The finding's attack: a component above the home is a link the
      # attacker planted in a parent they can write, pointing into a tree
      # whose authorized_keys is valid, so the walk would read keys from
      # somewhere other than the account's home. Every component of the home
      # is opened with O_NOFOLLOW against the descriptor of the one above, so
      # the link is refused whatever it points at.
      key = age_recipient(0_u8)
      target_seed = Random.rand(1_000_000)
      target = File.join(Dir.tempdir, "agesh-ak-anctarget-#{target_seed}")
      Dir.mkdir(target, 0o700)
      Dir.mkdir(File.join(target, "home"), 0o700)
      Dir.mkdir(File.join(target, "home", ".age"), 0o700)
      File.write(File.join(target, "home", ".age", "authorized_keys"), "#{key}\n")
      File.chmod(File.join(target, "home", ".age", "authorized_keys"), 0o600)
      begin
        with_ancestor_tree do |base, _home, _path|
          File.symlink(target, File.join(base, "link"))
          redirected = File.join(base, "link", "home", ".age", "authorized_keys")
          begin
            refute AgeSh::AuthorizedKeys.authorized?(redirected, key, spec_uid)
            assert AgeSh::AuthorizedKeys.insecure_path_reason(redirected, spec_uid)
          ensure
            File.delete(File.join(base, "link"))
          end
        end
      ensure
        File.delete(File.join(target, "home", ".age", "authorized_keys"))
        Dir.delete(File.join(target, "home", ".age"))
        Dir.delete(File.join(target, "home"))
        Dir.delete(target)
      end
    end

    it "refuses a home under a directory the group can write" do
      # A directory above the home is group-writable: anyone in the group can
      # replace the home entry there and plant a .age of their own, so the
      # walk refuses it like it refuses a writable home.
      key = age_recipient(0_u8)
      with_ancestor_tree do |base, _home, path|
        File.write(path, "#{key}\n")
        File.chmod(path, 0o600)
        File.chmod(base, 0o770)
        refute AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
        assert AgeSh::AuthorizedKeys.insecure_path_reason(path, spec_uid)
      end
    end

    it "accepts a sticky world-writable directory above the home, like /tmp" do
      # The sticky exception that makes /tmp work as a home applies above the
      # home too: a sticky directory stops anyone from replacing the entry
      # that is already there.
      key = age_recipient(0_u8)
      with_ancestor_tree do |base, _home, path|
        File.write(path, "#{key}\n")
        File.chmod(path, 0o600)
        File.chmod(base, 0o1777)
        assert AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
      end
    end

    it "refuses a home under a component that is not a directory" do
      # A directory above the home is a plain file: the walk cannot go through
      # it, and the refusal names it rather than passing it off as an absence.
      key = age_recipient(0_u8)
      with_ancestor_tree do |base, _home, _path|
        blocker = File.join(base, "blocker")
        File.write(blocker, "")
        File.chmod(blocker, 0o600)
        path = File.join(blocker, "home", ".age", "authorized_keys")
        begin
          refute AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
          assert AgeSh::AuthorizedKeys.insecure_path_reason(path, spec_uid)
        ensure
          File.delete(blocker)
        end
      end
    end

    it "refuses a home named by more components than the walk allows" do
      # The walk is bounded so the helper's work is: a home deeper than the
      # cap is refused instead of walked component by component.
      key = age_recipient(0_u8)
      seed = Random.rand(1_000_000)
      root = File.join(Dir.tempdir, "agesh-ak-deep-#{seed}")
      dirs = [] of String
      dir = root
      Dir.mkdir(root, 0o700)
      (AgeSh::AuthorizedKeys::MAX_WALK_DEPTH + 1).times do |i|
        dir = File.join(dir, "d#{i}")
        Dir.mkdir(dir, 0o700)
        dirs << dir
      end
      age_dir = File.join(dir, ".age")
      path = File.join(age_dir, "authorized_keys")
      Dir.mkdir(age_dir, 0o700)
      File.write(path, "#{key}\n")
      File.chmod(path, 0o600)
      begin
        refute AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
        assert AgeSh::AuthorizedKeys.insecure_path_reason(path, spec_uid)
      ensure
        File.delete(path)
        Dir.delete(age_dir)
        dirs.reverse_each { |deep| Dir.delete(deep) }
        Dir.delete(root)
      end
    end

    it "refuses an ancestor of the home owned by another account" do
      # Whoever owns a directory above the home can replace the entries below
      # it, so it must belong to the account the session is for or to root,
      # like the home itself. Changing an owner needs root.
      skip "needs root to own the ancestor as another account" unless LibC.geteuid == 0
      key = age_recipient(0_u8)
      with_ancestor_tree do |base, _home, path|
        File.write(path, "#{key}\n")
        File.chmod(path, 0o600)
        assert AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
        File.chown(base, 65534)
        begin
          refute AgeSh::AuthorizedKeys.authorized?(path, key, spec_uid)
          assert AgeSh::AuthorizedKeys.insecure_path_reason(path, spec_uid)
        ensure
          File.chown(base, spec_uid)
        end
      end
    end
  end
end
