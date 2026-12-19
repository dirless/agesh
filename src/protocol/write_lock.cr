module AgeSh
  # The lock that orders the writes of one session.
  #
  # Crystal's Mutex is not fair: unlocking wakes a waiting fiber, but the fiber
  # that unlocked runs on and takes the lock again before the woken one gets its
  # turn. A bulk sender whose writes never block therefore keeps everybody else
  # out, and a rekey, due exactly when a lot is being sent, would never happen.
  # A writer that cannot be left waiting uses `urgent`; while one waits, every
  # `synchronize` gives up its turn after its own write.
  class WriteLock
    @urgent = Atomic(Int32).new(0)

    def initialize
      @mutex = Mutex.new
    end

    def synchronize(& : -> T) : T forall T
      result = @mutex.synchronize { yield }
      # Unlocking has made the first waiter runnable, so it runs before this
      # fiber comes back for the lock.
      Fiber.yield if @urgent.get > 0
      result
    end

    def urgent(& : -> T) : T forall T
      @urgent.add(1)
      begin
        @mutex.synchronize { yield }
      ensure
        @urgent.sub(1)
      end
    end
  end
end
