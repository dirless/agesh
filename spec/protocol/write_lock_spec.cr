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

  # The handoff must not depend on the scheduler: an urgent writer counts
  # itself in before it queues for the lock, and a bulk writer that arrives
  # after that point must wait for it even when it wins the race for the
  # mutex itself, as it can on the multi-threaded runtime.
  it "lets no bulk writer in ahead of an urgent writer already waiting" do
    lock = AgeSh::WriteLock.new
    order = Channel(String).new(2)
    hold = Channel(Nil).new

    spawn do
      lock.urgent do
        order.send("urgent")
        hold.receive
      end
    end

    # Wait until the urgent writer has counted itself in, so the bulk writer
    # below arrives strictly after it.
    committed = false
    100_000.times do
      if lock.@urgent.get > 0
        committed = true
        break
      end
      Fiber.yield
    end
    assert committed, "the urgent writer never counted itself in"

    spawn do
      lock.synchronize { order.send("bulk") }
    end
    hold.send(nil)

    assert_equal "urgent", order.receive
    assert_equal "bulk", order.receive
  end

  # The decrement and the broadcast happen under the lock: a bulk writer that
  # read a non-zero counter parks holding the mutex, so a wake-up sent from
  # outside the lock could land in the gap between the read and the park and
  # be lost, stranding that writer until the next urgent write.
  it "keeps every bulk writer moving across back-to-back urgent writes" do
    lock = AgeSh::WriteLock.new
    turns = Atomic(Int32).new(0)
    bulk_done = Channel(Nil).new(2)
    urgent_done = Channel(Nil).new(4)

    2.times do
      spawn do
        20_000.times { lock.synchronize { turns.add(1) } }
        bulk_done.send(nil)
      end
    end
    4.times do
      spawn do
        100.times { lock.urgent { turns.add(1) } }
        urgent_done.send(nil)
      end
    end
    2.times { bulk_done.receive }
    4.times { urgent_done.receive }

    assert_equal 40_400, turns.get
  end

  # The urgent writer's cleanup runs even when its block raises, and still
  # under the lock, so a raising rekey cannot strand the bulk senders behind a
  # counter that never clears.
  it "clears the counter and wakes parked writers when an urgent writer raises" do
    lock = AgeSh::WriteLock.new
    order = Channel(String).new(3)
    hold = Channel(Nil).new
    raised = Channel(Nil).new

    spawn do
      begin
        lock.urgent do
          order.send("urgent")
          hold.receive
          raise AgeSh::Error.new("boom")
        end
      rescue AgeSh::Error
        order.send("raised")
        raised.send(nil)
      end
    end

    committed = false
    100_000.times do
      if lock.@urgent.get > 0
        committed = true
        break
      end
      Fiber.yield
    end
    assert committed, "the urgent writer never counted itself in"

    spawn do
      lock.synchronize { order.send("bulk") }
    end
    hold.send(nil)
    raised.receive

    assert_equal 0, lock.@urgent.get
    events = Set(String).new
    3.times { events << order.receive }
    assert_equal Set{"urgent", "raised", "bulk"}, events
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
