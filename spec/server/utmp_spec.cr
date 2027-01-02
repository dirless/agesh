require "file_utils"
require "../support/minitest_helper"

private def with_utmp_files(&)
  dir = File.tempname("agesh-utmp")
  Dir.mkdir_p(dir)
  begin
    utmp = File.join(dir, "utmp")
    wtmp = File.join(dir, "wtmp")
    File.write(utmp, "")
    File.write(wtmp, "")
    yield utmp, wtmp
  ensure
    FileUtils.rm_rf(dir)
  end
end

describe AgeSh::Server::Utmp do
  it "derives the line, id and host" do
    assert_equal "pts/3", AgeSh::Server::Utmp.line_of("/dev/pts/3")
    assert_equal "s/12", AgeSh::Server::Utmp.id_of("/dev/pts/12")
    assert_equal "tty1", AgeSh::Server::Utmp.id_of("/dev/tty1")
    assert_equal "1.2.3.4", AgeSh::Server::Utmp.host_of("1.2.3.4:5000")
    assert_equal "::1", AgeSh::Server::Utmp.host_of("[::1]:5000")
    assert_equal "unknown", AgeSh::Server::Utmp.host_of("unknown")
  end

  it "does nothing for an unprivileged server" do
    if LibC.geteuid != 0
      assert_nil AgeSh::Server::Utmp.session_start("/dev/pts/3", 42, "alice", "1.2.3.4:5")
    end
  end

  {% if flag?(:linux) && flag?(:gnu) && flag?(:x86_64) %}
    it "builds a 384-byte record" do
      assert_equal 384, sizeof(LibC::Utmpx)
      accounting = AgeSh::Server::Utmp::Accounting.new("pts/3", "pts/3"[-4..], 42, "alice", "1.2.3.4")
      time = Time.unix(1_700_000_000)
      entry = AgeSh::Server::Utmp.build_record(accounting, AgeSh::Server::Utmp::USER_PROCESS, time)
      assert_equal 7, entry.ut_type
      assert_equal 42, entry.ut_pid
      assert_equal 1_700_000_000, entry.ut_tv_sec
      assert_equal "pts/3", String.new(entry.ut_line.to_unsafe)
      assert_equal "alice", String.new(entry.ut_user.to_unsafe)
      assert_equal "1.2.3.4", String.new(entry.ut_host.to_unsafe)
      assert_equal "ts/3".to_slice.to_a, entry.ut_id.to_a
    end

    it "keeps a long user name terminated" do
      accounting = AgeSh::Server::Utmp::Accounting.new("pts/3", "ts/3", 1, "u" * 40, "h")
      entry = AgeSh::Server::Utmp.build_record(accounting, AgeSh::Server::Utmp::USER_PROCESS)
      assert_equal 0, entry.ut_user[31]
    end

    it "zeroes user and host on a DEAD_PROCESS record" do
      accounting = AgeSh::Server::Utmp::Accounting.new("pts/3", "ts/3", 42, "alice", "1.2.3.4")
      dead = AgeSh::Server::Utmp.build_record(accounting, AgeSh::Server::Utmp::DEAD_PROCESS)
      assert_equal 8, dead.ut_type
      assert_equal 0, dead.ut_user[0]
      assert_equal 0, dead.ut_host[0]
      alive = AgeSh::Server::Utmp.build_record(accounting, AgeSh::Server::Utmp::USER_PROCESS)
      assert_equal "alice", String.new(alive.ut_user.to_unsafe)
      assert_equal "1.2.3.4", String.new(alive.ut_host.to_unsafe)
    end

    it "wraps seconds past 2038 instead of dropping the record" do
      accounting = AgeSh::Server::Utmp::Accounting.new("pts/3", "ts/3", 42, "alice", "1.2.3.4")
      entry = AgeSh::Server::Utmp.build_record(accounting, AgeSh::Server::Utmp::USER_PROCESS, Time.unix(4_000_000_000))
      assert_equal 4_000_000_000_u64, entry.ut_tv_sec
    end

    it "appends start and end records to a wtmp file" do
      dir = File.tempname("agesh-utmp")
      Dir.mkdir_p(dir)
      begin
        utmp = File.join(dir, "utmp")
        wtmp = File.join(dir, "wtmp")
        File.write(utmp, "")
        File.write(wtmp, "")
        accounting = AgeSh::Server::Utmp.session_start("/dev/pts/9", 99, "alice", "[::1]:22", utmp, wtmp, force: true)
        refute_nil accounting
        AgeSh::Server::Utmp.session_end(accounting, utmp, wtmp)

        bytes = File.read(wtmp).to_slice
        assert_equal 768, bytes.size
        assert_equal 7, IO::ByteFormat::LittleEndian.decode(Int16, bytes[0, 2])
        assert_equal 8, IO::ByteFormat::LittleEndian.decode(Int16, bytes[384, 2])
        assert_equal "pts/9", String.new(bytes[8, 32].to_unsafe)
        assert_equal "::1", String.new(bytes[76, 256].to_unsafe)
      ensure
        FileUtils.rm_rf(dir)
      end
    end

    it "replaces the record of the same line and appends another" do
      with_utmp_files do |utmp, wtmp|
        first = AgeSh::Server::Utmp.session_start("/dev/pts/8", 80, "alice", "h:1", utmp, wtmp, force: true)
        AgeSh::Server::Utmp.session_start("/dev/pts/9", 90, "bob", "h:1", utmp, wtmp, force: true)
        AgeSh::Server::Utmp.session_end(first, utmp, wtmp)

        bytes = File.read(utmp).to_slice
        assert_equal 768, bytes.size
        assert_equal 8, IO::ByteFormat::LittleEndian.decode(Int16, bytes[0, 2])
        assert_equal 7, IO::ByteFormat::LittleEndian.decode(Int16, bytes[384, 2])
        assert_equal 1152, File.size(wtmp)
      end
    end

    # /var/run may be writable by other local users, so the path can hold a
    # planted file: only a regular file owned by root or the writing uid is
    # written through.
    it "skips a path that is not a regular file" do
      with_utmp_files do |utmp, wtmp|
        FileUtils.rm(utmp)
        assert_equal 0, LibC.mkfifo(utmp, 0o600)
        accounting = AgeSh::Server::Utmp.session_start("/dev/pts/9", 99, "alice", "h:1", utmp, wtmp, force: true)
        refute_nil accounting
        assert_equal 384, File.size(wtmp)
      end
    end

    it "refuses a file owned by another uid" do
      if LibC.geteuid == 0
        with_utmp_files do |utmp, wtmp|
          assert_equal 0, LibC.chown(utmp.to_unsafe, 65534, 65534)
          assert_equal 0, LibC.chown(wtmp.to_unsafe, 65534, 65534)
          AgeSh::Server::Utmp.session_start("/dev/pts/9", 99, "alice", "h:1", utmp, wtmp, force: true)
          assert_equal 0, File.size(utmp)
          assert_equal 0, File.size(wtmp)
        end
      end
    end

    # Any user who can read utmp can hold a lock on it. glibc waits ten seconds
    # for that, with every other session stopped.
    it "neither waits long nor loses the wtmp record when the files are locked" do
      with_utmp_files do |utmp, wtmp|
        File.open(utmp) do |utmp_io|
          File.open(wtmp) do |wtmp_io|
            [utmp_io, wtmp_io].each do |io|
              request = LibC::UtmpFlock.new(l_type: 0_i16) # F_RDLCK
              assert_equal 0, LibC.fcntl(io.fd, LibC::F_OFD_SETLK, pointerof(request))
            end
            ticks = 0
            done = false
            spawn do
              until done
                ticks += 1
                sleep 5.milliseconds
              end
            end

            started = Time.instant
            AgeSh::Server::Utmp.session_start("/dev/pts/9", 99, "alice", "h:1", utmp, wtmp, force: true)
            elapsed = Time.instant - started
            done = true

            assert elapsed < 2.seconds
            assert ticks > 5, "other fibers were blocked"
            assert_equal 0, File.size(utmp)
            assert_equal 384, File.size(wtmp)
          end
        end
      end
    end
  {% end %}
end
