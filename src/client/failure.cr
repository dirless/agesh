module AgeSh
  module Client
    # The first failure a proxy fiber ran into, handed to the fiber that waits
    # for the session to end.
    #
    # Every proxy fiber records its own failure and one fiber then reads what
    # was recorded, so the value crosses fibers. Under `--threads` those fibers
    # can run on different threads, so the hand-off is guarded rather than left
    # to the scheduler.
    class Failure
      @error : Exception?

      def initialize
        @mutex = Mutex.new
      end

      # Keeps the first failure: it is the one that explains why the session
      # ended, and later ones are its consequences.
      def record(error : Exception) : Nil
        @mutex.synchronize { @error ||= error }
      end

      def get : Exception?
        @mutex.synchronize { @error }
      end
    end
  end
end
