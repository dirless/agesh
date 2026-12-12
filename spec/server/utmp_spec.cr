require "file_utils"
require "../support/minitest_helper"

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
        LibC.utmpxname("/var/run/utmp")
        FileUtils.rm_rf(dir)
      end
    end
  {% end %}
end
