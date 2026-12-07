require "../support/minitest_helper"

# One proxy fiber records why the session ended and another fiber reads it, so
# the value crosses fibers and the hand-off has to survive both of them.
describe AgeSh::Client::Failure do
  it "starts with no failure recorded" do
    assert_nil AgeSh::Client::Failure.new.get
  end

  it "keeps the first error and ignores the ones that follow it" do
    failure = AgeSh::Client::Failure.new
    first = AgeSh::Error.new("connection reset by peer")

    failure.record(first)
    failure.record(AgeSh::Error.new("broken pipe"))
    failure.record(RuntimeError.new("something else"))

    # The first failure explains the end of the session; the rest are its
    # consequences and would hide the cause.
    assert_same first, failure.get
  end

  it "is readable from another fiber" do
    failure = AgeSh::Client::Failure.new
    error = AgeSh::Error.new("host closed the connection")
    read = Channel(Exception?).new(1)

    failure.record(error)
    spawn { read.send(failure.get) }

    assert_same error, read.receive
  end

  it "keeps exactly one of many concurrent records" do
    failure = AgeSh::Client::Failure.new
    recorded = Array(Exception).new(8)
    sent = Channel(Nil).new(8)

    8.times do |index|
      error = AgeSh::Error.new("fiber #{index} failed")
      recorded << error
      spawn do
        failure.record(error)
        sent.send(nil)
      end
    end
    8.times { sent.receive }

    kept = failure.get || flunk "one of the concurrent records must survive"
    assert recorded.any?(&.same?(kept)),
      "recorded #{kept.message.inspect}, which no fiber recorded"
  end
end
