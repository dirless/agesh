require "../support/minitest_helper"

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
end
