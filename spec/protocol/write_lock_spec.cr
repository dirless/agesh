require "../support/minitest_helper"

describe AgeSh::WriteLock do
  # Senders that take the lock again and again and never wait for anything
  # else, as a bulk copy over a fast connection does.
  it "lets an urgent writer in while bulk senders never pause" do
    lock = AgeSh::WriteLock.new
    running = Atomic(Bool).new(true)
    turns = Atomic(Int32).new(0)
    entries = [] of Int32
    finished = Channel(Nil).new(3)

    2.times do
      spawn do
        while running.get && turns.get < 100_000
          lock.synchronize do
            # The urgent writer arrives while the lock is held.
            if turns.add(1) == 9
              spawn do
                lock.urgent { entries << turns.get }
                running.set(false)
                finished.send(nil)
              end
              Fiber.yield
            end
          end
        end
        finished.send(nil)
      end
    end
    3.times { finished.receive }

    entry = entries.first
    assert entry <= 13, "the urgent writer waited for #{entry - 10} turns"
  end

  it "returns what the block does and releases the lock when it raises" do
    lock = AgeSh::WriteLock.new
    assert_equal 1, lock.synchronize { 1 }
    assert_equal 2, lock.urgent { 2 }
    assert_raises(AgeSh::Error) { lock.synchronize { raise AgeSh::Error.new("x") } }
    assert_raises(AgeSh::Error) { lock.urgent { raise AgeSh::Error.new("x") } }
    assert_equal 3, lock.synchronize { 3 }
  end
end
