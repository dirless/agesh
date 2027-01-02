# The prelude does not pull `Sync::ConditionVariable` in on its own.
require "sync/condition_variable"

module AgeSh
  # The lock that orders the writes of one session.
  #
  # Crystal's Mutex is not fair: unlocking wakes a waiting fiber, but the fiber
  # that unlocked can take the lock again before the woken one runs, and on a
  # multi-threaded runtime the woken fiber races for it from wherever it woke.
  # A bulk sender whose writes never block therefore keeps everybody else out,
  # and a rekey, due exactly when a lot is being sent, would never happen.
  # A writer that cannot be left waiting uses `urgent`; while one waits, every
  # `synchronize` parks on the gate until it has gone through, so the handoff
  # is a check of the counter rather than a bet on the scheduler.
  class WriteLock
    @urgent = Atomic(Int32).new(0)

    def initialize
      @mutex = Mutex.new
      @gate = Sync::ConditionVariable.new(@mutex)
    end

    def synchronize(& : -> T) : T forall T
      @mutex.synchronize do
        # Park while an urgent writer waits, so it never queues behind bulk
        # writes it cannot overtake. Waiting releases the mutex, so the urgent
        # writer always finds the lock free, and the broadcast that follows its
        # write wakes every parked writer.
        while @urgent.get > 0
          @gate.wait
        end
        yield
      end
    end

    def urgent(& : -> T) : T forall T
      # Counted in before queueing for the lock: a writer arriving from here on
      # sees the urgent writer waiting and parks instead of competing.
      @urgent.add(1)
      @mutex.synchronize do
        begin
          yield
        ensure
          # Cleared and broadcast under the lock: a bulk writer that has read
          # the counter and is about to park holds the mutex until it does, so
          # a wake-up from outside the lock could land in the gap and be lost,
          # stranding that writer until the next urgent write.
          @urgent.sub(1)
          @gate.broadcast
        end
      end
    end
  end
end
