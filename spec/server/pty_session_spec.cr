require "../support/minitest_helper"

# Smoke test of the PTY session path: fork the user's shell on a pty and type
# into it. It catches a shell that never execs or never echoes, but it cannot
# see the two termios-level bugs fixed alongside it: opening the slave without
# O_NOCTTY only breaks when the process has no controlling terminal (a test
# usually has one), and a buffered PTY loses keystrokes only through the proxy,
# which this drives directly. bench-bin/pty_test.py runs the real client and
# server through a pty and does catch both.
describe AgeSh::UserSession do
  it "starts the user's shell on a pty and delivers keystrokes to it" do
    username = ENV["USER"]? || "root"
    info = AgeSh::UserInfo.lookup(username) || raise "no passwd entry for #{username}"
    marker = "agesh-pty-spec-#{Random.rand(1_000_000)}"

    master_fd, slave_path = AgeSh::PTY.allocate
    pid = AgeSh::UserSession.spawn_with_master(master_fd, slave_path, info, "xterm", 24_u32, 80_u32)

    io = IO::FileDescriptor.new(master_fd)
    io.sync = true
    collected = Channel(String).new(1)

    spawn do
      output = IO::Memory.new
      buf = Bytes.new(4096)
      loop do
        count = io.read(buf)
        break if count == 0
        output.write(buf[0, count])
        break if output.to_s.includes?(marker)
      end
      collected.send(output.to_s) rescue nil
    rescue IO::Error
      collected.send("") rescue nil
    end

    spawn do
      sleep 200.milliseconds
      io.write("echo #{marker}\n".to_slice) rescue nil
    end

    output = select
    when text = collected.receive
      text
    when timeout(15.seconds)
      ""
    end

    begin
      assert output.includes?(marker), "the shell never echoed the marker, got: #{output.inspect}"
    ensure
      io.close rescue nil
      # Closing the master does not always end the shell, and waiting on a live
      # child would hang the suite.
      LibC.kill(pid, LibC::SIGKILL) rescue nil
      AgeSh::UserSession.wait(pid) rescue nil
    end
  end
end
