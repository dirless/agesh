require "../support/minitest_helper"

private def resize_payload(rows : UInt32, cols : UInt32) : Bytes
  payload = Bytes.new(8)
  IO::ByteFormat::BigEndian.encode(rows, payload[0, 4])
  IO::ByteFormat::BigEndian.encode(cols, payload[4, 4])
  payload
end

private def with_pty(&)
  master_fd, _slave_path = AgeSh::PTY.allocate
  begin
    yield master_fd
  ensure
    LibC.close(master_fd)
  end
end

describe "window resize handling" do
  it "ignores a payload shorter than eight bytes" do
    with_pty do |master_fd|
      AgeSh::PTY.set_winsize(master_fd, 40_u16, 120_u16)

      assert_nil AgeSh::PTY.apply_resize_payload(master_fd, Bytes.new(7))

      winsize = AgeSh::PTY.get_winsize(master_fd)
      assert_equal 40, winsize.ws_row
      assert_equal 120, winsize.ws_col
    end
  end

  it "clamps rows and cols above UInt16::MAX instead of raising" do
    with_pty do |master_fd|
      size = AgeSh::PTY.apply_resize_payload(master_fd, resize_payload(70_000_u32, 100_000_u32))

      assert_equal({65_535_u16, 65_535_u16}, size)

      winsize = AgeSh::PTY.get_winsize(master_fd)
      assert_equal 65_535, winsize.ws_row
      assert_equal 65_535, winsize.ws_col
    end
  end

  it "applies a valid size to the PTY" do
    with_pty do |master_fd|
      size = AgeSh::PTY.apply_resize_payload(master_fd, resize_payload(43_u32, 132_u32))

      assert_equal({43_u16, 132_u16}, size)

      winsize = AgeSh::PTY.get_winsize(master_fd)
      assert_equal 43, winsize.ws_row
      assert_equal 132, winsize.ws_col
    end
  end
end
