require "../support/minitest_helper"

# The client exits with the shell convention 128+n when a signal ends it, so a
# wrapper such as ssh or a shell can still tell a killed client from a clean one.
describe AgeSh::Client::Terminal do
  it "maps each trapped signal to 128+n" do
    assert_equal 143, AgeSh::Client::Terminal.signal_exit_code(Signal::TERM.value)
    assert_equal 129, AgeSh::Client::Terminal.signal_exit_code(Signal::HUP.value)
    assert_equal 130, AgeSh::Client::Terminal.signal_exit_code(Signal::INT.value)
    assert_equal 131, AgeSh::Client::Terminal.signal_exit_code(Signal::QUIT.value)
  end
end
