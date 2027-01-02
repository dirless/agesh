require "c/grp"
require "c/pwd"
require "../util/deadline"

# What the helper threads work on. Everything here is plain C data, allocated
# with malloc: a helper thread is unknown to the garbage collector, so it must
# never see or make a Crystal object.
lib LibBlocking
  alias Work = Job* -> Void

  # One of the pool's fixed positions. `state` has to stay the first field: the
  # code reaches it as an Atomic(Int32) through the slot's own address.
  struct Slot
    state : Int32
    key_len : Int32
    key : UInt8[256]
    # The subject the slot's share of the reserved lane is charged to: the
    # account the call resolved it for, or the key when the call named none.
    subject_len : Int32
    subject : UInt8[256]
  end

  # The names a lookup of several groups has collected so far.
  struct Names
    text : UInt8*
    used : Int32
    capacity : Int32
  end

  struct Job
    slot : Slot*
    work : Work
    # The write end of the completion pipe. The helper closes it.
    write_fd : Int32
    # What the work function was asked, and what it answered. The input is
    # NUL-terminated at in_len. The output is malloc memory the work function
    # allocates; it is freed together with the job.
    arg : Int64
    arg2 : Int64
    in_ptr : UInt8*
    in_len : Int32
    out_ptr : UInt8*
    out_len : Int32
    status : Int32
    # The pool's counters, so a spec can see that every job was freed once.
    counters : Int64*
  end
end

lib LibC
  fun pthread_attr_init(attr : PthreadAttrT*) : Int
  fun pthread_attr_setstacksize(attr : PthreadAttrT*, size : SizeT) : Int
  fun pthread_attr_setdetachstate(attr : PthreadAttrT*, state : Int) : Int
end

module AgeSh
  module Server
    # Runs calls that can block for as long as a directory service or a hung
    # mount likes (getpwnam_r, getgrouplist, getgrgid_r, getspnam_r, reading a
    # file in a home directory) on helper threads, so that the one thread that
    # runs every connection fiber is never stuck in them.
    #
    # A helper is a plain detached pthread made with libc's own pthread_create,
    # not Crystal's Thread. The garbage collector stops the world by signalling
    # every thread it knows and waiting for each to answer; a thread in an
    # uninterruptible kernel wait (FUSE, NFS) never would, and the freeze would
    # only move into the next collection. A thread the collector has never
    # heard of is not waited for. The price is that a helper may do nothing a
    # Crystal runtime thread does: its body is a function without a closure that
    # makes raw libc calls on malloc memory, and nothing else (no String, Array,
    # exception, fiber, Thread.current or log line, and no checked arithmetic,
    # whose failure would raise). Every signal is blocked in it.
    #
    # The table has two lanes. The first MAX_HELPERS - RESERVED_HELPERS slots are
    # general; the last RESERVED_HELPERS are only for calls that claim a local
    # account (one /etc/passwd names, resolved to the account it is), so that a
    # flood of calls for unknown names cannot lock the administrator out while a
    # directory service hangs. The slot state machine below is the same in both
    # lanes.
    #
    # The waiting fiber is told by a byte on a pipe and reads it with a timeout.
    # After the timeout the job is abandoned and the login is refused.
    #
    # Who frees what. A job lives in one slot of the pool's table, and the slot's
    # state says who owns the job:
    #
    #   RUNNING    the helper owns the job; the fiber waits.
    #   DONE       the helper finished first and does not touch the job again;
    #              the fiber owns it, copies the answer, frees the job, and sets
    #              the slot FREE.
    #   ABANDONED  the fiber gave up first and does not touch the job again; the
    #              helper owns it: when its call finally returns, it frees the
    #              job and sets the slot FREE. Until then the slot stays taken,
    #              which is what bounds the number of stuck helpers.
    #
    # The helper moves RUNNING to DONE when it finishes, the fiber moves RUNNING
    # to ABANDONED on its timeout, both with one compare-and-swap, so exactly one
    # of them wins and the loser sees that. In the interleavings:
    #
    #   helper finishes, fiber still waiting   helper wins; the fiber is woken by
    #                                          the byte, frees the job.
    #   timeout, helper still blocked          fiber wins; the helper frees later.
    #   timeout and finish at the same moment  whoever the swap picks; the other
    #                                          side reads the state and does the
    #                                          matching thing. A fiber that loses
    #                                          takes the answer as if the byte
    #                                          had arrived.
    #   thread could not be created            the fiber, which never gave the job
    #                                          away, frees it.
    #
    # The pipe: the fiber closes the read end and the helper the write end, each
    # once and whatever happens. The helper copies the write end's number and the
    # slot's address out of the job before the swap, because it must not read the
    # job after it. A helper writing to a pipe whose reader is gone gets EPIPE;
    # SIGPIPE is blocked in it, so that is only an error code it ignores.
    module Blocking
      FREE      = 0
      RUNNING   = 1
      DONE      = 2
      ABANDONED = 3

      # How many helpers may be alive, and for how long a call may take.
      MAX_HELPERS = 16
      TIMEOUT     = 5.seconds

      # How many of those only a call that claims a local account may use (the
      # account, see `LocalAccounts`). A peer with throwaway keys can keep every
      # other helper stuck by asking for unknown names while a directory service
      # hangs; these stay free for the administrator and the other local
      # accounts. The claim is charged to the account the call resolved it for
      # (`subject`), not to the key the caller spelled: one account holds at most
      # MAX_RESERVED_PER_SUBJECT of them across all its lookups, however its keys
      # are spelled, so a local user who hangs their own home cannot take them
      # all and one account's keys cannot multiply its share. A peer that names
      # known local accounts can still hold some of them while a directory
      # service hangs; the reservation bounds that, it does not prevent it.
      RESERVED_HELPERS         = 4
      MAX_RESERVED_PER_SUBJECT = 2

      # A helper holds one lookup and no more, so its stack is small, but it is
      # set explicitly: musl's default is 128 KiB, little for an NSS module.
      STACK_BYTES = 1_u64 * 1024 * 1024

      {% if flag?(:darwin) %}
        PTHREAD_CREATE_DETACHED = 2
      {% else %}
        PTHREAD_CREATE_DETACHED = 1
      {% end %}

      # One user, or one home owner, may hold this many helpers at a time, and
      # one that has been abandoned blocks the key until it returns. A key names
      # one kind of call for one subject ("name:", "uid:", "groups:", "path:",
      # "group:"): getgrouplist has its own, because glibc asks every configured
      # source for it even for a local account, so it can hang where the key
      # file read and the shadow lookup of the same account do not, and a stuck
      # one must not block those at the account's next login.
      MAX_PER_KEY =   4
      MAX_KEY     = 255

      # How often a call that found no free helper tries again.
      RETRY = 5.milliseconds

      # How often a waiting fiber looks up whether its connection is still there.
      TICK = 50.milliseconds

      # Rate limit for the log lines about refused lookups: the peer chooses
      # when they happen.
      FAILURE_LOG = LogThrottle.new(60.seconds)

      NEVER_CLOSED = -> { false }

      enum Result
        # The helper answered; `status` and `data` are its answer.
        Done
        TimedOut
        # The connection went away while the helper was working.
        Cancelled
        # Every helper, or this key's share of them, stayed in use.
        Busy
        # An earlier call of this key is abandoned and still stuck in a helper
        # the call needs: in the general lane for a call that does not claim a
        # local account, in the reserved lane for one that does.
        KeyBlocked
        # No thread, pipe or memory could be had.
        Unavailable
        # The key is too long to be a name: nobody has one.
        TooLong
      end

      struct Outcome
        getter result : Result
        getter status : Int32
        getter data : Bytes

        def initialize(@result : Result, @status : Int32 = 0, @data : Bytes = Bytes.empty)
        end

        def done? : Bool
          @result.done?
        end
      end

      # Raised when a lookup cannot be made, so the login that needs it is
      # refused rather than let through unchecked.
      class Failure < Error
      end

      class Pool
        @slots : Pointer(LibBlocking::Slot)
        # started, freed: how many jobs were made and how many were freed.
        @counters : Pointer(Int64)
        @mutex = Mutex.new

        getter max_helpers : Int32
        getter timeout : Time::Span
        # The last `reserved` slots of the table are the reserved lane; the
        # ones before them are the general lane.
        getter reserved : Int32

        def initialize(@max_helpers : Int32 = MAX_HELPERS, @timeout : Time::Span = TIMEOUT, @max_per_key : Int32 = MAX_PER_KEY,
                       reserved : Int32 = 0, @max_reserved_per_subject : Int32 = MAX_RESERVED_PER_SUBJECT)
          @reserved = reserved.clamp(0, @max_helpers)
          @slots = LibC.malloc(LibC::SizeT.new(sizeof(LibBlocking::Slot)) * @max_helpers).as(LibBlocking::Slot*)
          Intrinsics.memset(@slots.as(Void*), 0_u8, UInt64.new(sizeof(LibBlocking::Slot)) * @max_helpers, false)
          @counters = LibC.malloc(16).as(Int64*)
          @counters[0] = 0_i64
          @counters[1] = 0_i64
        end

        # The table is only given back when no helper is left that could still
        # touch it; otherwise it is kept for the life of the process.
        def finalize
          return if busy_slots > 0
          LibC.free(@slots.as(Void*))
          LibC.free(@counters.as(Void*))
        end

        # How many jobs were made, and how many have been freed: once each.
        def started : Int64
          @counters.as(Atomic(Int64)*).value.get
        end

        def freed : Int64
          (@counters + 1).as(Atomic(Int64)*).value.get
        end

        # Slots in use: running, waiting to be collected, or abandoned.
        def busy_slots : Int32
          count = 0
          @max_helpers.times { |index| count += 1 unless state_of(@slots + index).value.get == FREE }
          count
        end

        def abandoned_slots : Int32
          count = 0
          @max_helpers.times { |index| count += 1 if state_of(@slots + index).value.get == ABANDONED }
          count
        end

        # Runs `work` on a helper and waits for it. `key` is the user name or the
        # uid the call is for. The input is copied. `closed` is asked every TICK
        # while waiting: when it is true the call is given up, as a timeout is.
        # The timeout covers the wait for a free helper too: several logins of
        # one account at the same moment are normal and take turns.
        #
        # `local` says the call is for an account the local files name, and
        # `subject` the account it resolved that to (its uid, as a string): the
        # key is the spelling the caller happened to have, the subject is who
        # the call is about. A local call takes a general helper when one is
        # free and a reserved one otherwise; any other call may only take a
        # general one. It is the caller's claim and only picks the lane: nothing
        # it asks for or is answered differs.
        def call(
          key : String,
          work : LibBlocking::Work,
          input : Bytes = Bytes.empty,
          arg : Int64 = 0_i64,
          arg2 : Int64 = 0_i64,
          closed : Proc(Bool) = NEVER_CLOSED,
          timeout : Time::Span = @timeout,
          local : Bool = false,
          subject : String? = nil,
        ) : Outcome
          return Outcome.new(Result::TooLong) if too_long?(key, subject)

          deadline = Time.instant + timeout
          slot, refusal = reserve(key, local, subject)
          while slot.nil? && refusal.busy? && Time.instant < deadline
            return Outcome.new(Result::Cancelled) if closed.call
            sleep RETRY
            slot, refusal = reserve(key, local, subject)
          end
          return Outcome.new(refusal) unless slot

          job = make_job(slot, work, input, arg, arg2)
          unless job
            state_of(slot).value.set(FREE)
            return Outcome.new(Result::Unavailable)
          end

          fds = uninitialized LibC::Int[2]
          if LibC.pipe2(fds, LibC::O_CLOEXEC) < 0
            free_job(job)
            state_of(slot).value.set(FREE)
            return Outcome.new(Result::Unavailable)
          end
          job.value.write_fd = fds[1]
          reader = IO::FileDescriptor.new(fds[0])

          unless start_thread(job)
            LibC.close(fds[1])
            reader.close
            free_job(job)
            state_of(slot).value.set(FREE)
            return Outcome.new(Result::Unavailable)
          end

          # From here the helper may be running: the job is only the fiber's
          # again once the slot says DONE. The slot alone decides that, not how
          # the wait ended: a pipe that failed under a running helper must not
          # lead to freeing what the helper still uses.
          ended = wait(reader, deadline, closed)
          _, won = state_of(slot).value.compare_and_set(RUNNING, ABANDONED)
          if won
            reader.close
            return Outcome.new(ended)
          end

          status = job.value.status
          data = Bytes.new(job.value.out_len)
          data.copy_from(job.value.out_ptr, job.value.out_len) if job.value.out_len > 0
          free_job(job)
          state_of(slot).value.set(FREE)
          reader.close
          Outcome.new(Result::Done, status, data)
        end

        # The first free slot `key` may take, or why there is none. The key's
        # own limits count both lanes: at most @max_per_key slots in all. The
        # reserved lane is capped per subject instead: the call's `subject`, or
        # its key when it named none, holds at most @max_reserved_per_subject of
        # them across every key of that subject. An abandoned slot blocks the
        # key that left it -- a non-local call by any of them, a local one only
        # for the reserved lane: its general slots stay open to it, or a peer
        # could name a local account, leave lookups stuck under it, and keep the
        # account out of the lane reserved for it.
        private def reserve(key : String, local : Bool, subject : String?) : {Pointer(LibBlocking::Slot)?, Result}
          general = @max_helpers - @reserved
          charged = subject || key
          @mutex.synchronize do
            usage = scan_slots(key, charged, general)
            unless local
              return {nil, Result::KeyBlocked} if usage[:abandoned_general] || usage[:abandoned_reserved]
            end
            return {nil, Result::Busy} if usage[:live] >= @max_per_key
            free = usage[:free]
            if free.nil? && local && usage[:live_reserved] < @max_reserved_per_subject
              return {nil, Result::KeyBlocked} if usage[:abandoned_reserved]
              free = usage[:free_reserved]
            end
            return {nil, Result::Busy} unless free
            _, taken = state_of(free).value.compare_and_set(FREE, RUNNING)
            return {nil, Result::Busy} unless taken
            free.value.key_len = key.bytesize
            key.to_unsafe.copy_to(free.value.key.to_unsafe, key.bytesize)
            free.value.subject_len = charged.bytesize
            charged.to_unsafe.copy_to(free.value.subject.to_unsafe, charged.bytesize)
            {free, Result::Done}
          end
        end

        # A walk over the whole table for one call: how many slots `key` holds
        # in either lane, how many reserved ones `charged` already holds,
        # whether `key` left an abandoned slot in either lane, and the first
        # free slot of each lane.
        private def scan_slots(key : String, charged : String, general : Int32)
          live = 0
          live_reserved = 0
          abandoned_general = false
          abandoned_reserved = false
          free = nil
          free_reserved = nil
          @max_helpers.times do |index|
            slot = @slots + index
            state = state_of(slot).value.get
            if state == FREE
              if index < general
                free ||= slot
              else
                free_reserved ||= slot
              end
              next
            end
            live_reserved += 1 if index >= general && same_subject?(slot, charged)
            next unless same_key?(slot, key)
            live += 1
            if index >= general
              abandoned_reserved = true if state == ABANDONED
            else
              abandoned_general = true if state == ABANDONED
            end
          end
          {live: live, live_reserved: live_reserved, abandoned_general: abandoned_general, abandoned_reserved: abandoned_reserved, free: free, free_reserved: free_reserved}
        end

        private def same_key?(slot : Pointer(LibBlocking::Slot), key : String) : Bool
          slot.value.key_len == key.bytesize &&
            Bytes.new(slot.value.key.to_unsafe, key.bytesize) == key.to_slice
        end

        private def same_subject?(slot : Pointer(LibBlocking::Slot), subject : String) : Bool
          slot.value.subject_len == subject.bytesize &&
            Bytes.new(slot.value.subject.to_unsafe, subject.bytesize) == subject.to_slice
        end

        # A key or a subject too long to be stored in a slot.
        private def too_long?(key : String, subject : String?) : Bool
          key.bytesize > MAX_KEY || !subject.nil? && subject.bytesize > MAX_KEY
        end

        private def make_job(slot, work, input : Bytes, arg : Int64, arg2 : Int64) : Pointer(LibBlocking::Job)?
          job = LibC.malloc(sizeof(LibBlocking::Job)).as(LibBlocking::Job*)
          return if job.null?
          Intrinsics.memset(job.as(Void*), 0_u8, UInt64.new(sizeof(LibBlocking::Job)), false)
          job.value.slot = slot
          job.value.work = work
          job.value.arg = arg
          job.value.arg2 = arg2
          job.value.counters = @counters
          job.value.write_fd = -1
          input_ptr = LibC.malloc(LibC::SizeT.new(input.size) + 1).as(UInt8*)
          if input_ptr.null?
            LibC.free(job.as(Void*))
            return
          end
          input.to_unsafe.copy_to(input_ptr, input.size) if input.size > 0
          input_ptr[input.size] = 0_u8
          job.value.in_ptr = input_ptr
          job.value.in_len = input.size
          Blocking.count(@counters, 0)
          job
        end

        private def free_job(job : Pointer(LibBlocking::Job)) : Nil
          Blocking.free_job(job)
        end

        private def state_of(slot : Pointer(LibBlocking::Slot)) : Atomic(Int32)*
          slot.as(Atomic(Int32)*)
        end

        # Why the wait ended. Done is what the pipe says; the slot has the say.
        private def wait(reader : IO::FileDescriptor, deadline : Time::Instant, closed : Proc(Bool)) : Result
          byte = Bytes.new(1)
          loop do
            remaining = deadline - Time.instant
            return Result::TimedOut if remaining <= Time::Span.zero
            return Result::Cancelled if closed.call
            reader.read_timeout = {remaining, TICK}.min
            begin
              return reader.read(byte) == 1 ? Result::Done : Result::Unavailable
            rescue IO::TimeoutError
            rescue IO::Error
              return Result::Unavailable
            end
          end
        end

        # A detached thread that is unknown to the collector; see the module's
        # comment. Signals are blocked in the creating thread around the call,
        # so the new one starts with all of them blocked.
        private def start_thread(job : Pointer(LibBlocking::Job)) : Bool
          attr = uninitialized LibC::PthreadAttrT
          return false unless LibC.pthread_attr_init(pointerof(attr)) == 0
          configured = LibC.pthread_attr_setstacksize(pointerof(attr), LibC::SizeT.new(STACK_BYTES)) == 0 &&
                       LibC.pthread_attr_setdetachstate(pointerof(attr), PTHREAD_CREATE_DETACHED) == 0

          created = 1
          if configured
            all = uninitialized LibC::SigsetT
            previous = uninitialized LibC::SigsetT
            LibC.sigfillset(pointerof(all))
            LibC.pthread_sigmask(LibC::SIG_SETMASK, pointerof(all), pointerof(previous))
            thread = uninitialized LibC::PthreadT
            created = LibC.pthread_create(pointerof(thread), pointerof(attr), ->Blocking.thread_main(Void*), job.as(Void*))
            LibC.pthread_sigmask(LibC::SIG_SETMASK, pointerof(previous), Pointer(LibC::SigsetT).null)
          end
          LibC.pthread_attr_destroy(pointerof(attr))
          created == 0
        end
      end

      # --- Helper side: raw libc calls only, from here to the end of the module.

      # The thread's body. Nothing in it may allocate Crystal memory or raise.
      def self.thread_main(arg : Void*) : Void*
        job = arg.as(LibBlocking::Job*)
        all = uninitialized LibC::SigsetT
        LibC.sigfillset(pointerof(all))
        LibC.pthread_sigmask(LibC::SIG_SETMASK, pointerof(all), Pointer(LibC::SigsetT).null)

        job.value.work.call(job)

        # Copied before the swap: after it the job may already be the fiber's.
        write_fd = job.value.write_fd
        slot = job.value.slot
        _, won = slot.as(Atomic(Int32)*).value.compare_and_set(RUNNING, DONE)
        if won
          byte = 1_u8
          LibC.write(write_fd, pointerof(byte).as(Void*), 1)
          LibC.close(write_fd)
        else
          # The fiber gave up and left the job to this thread.
          LibC.close(write_fd)
          free_job(job)
          slot.as(Atomic(Int32)*).value.set(FREE)
        end
        Pointer(Void).null
      end

      # Counters live in malloc memory next to the slots: 0 is jobs made, 1 jobs
      # freed.
      def self.count(counters : Pointer(Int64), index : Int32) : Nil
        (counters + index).as(Atomic(Int64)*).value.add(1_i64)
        nil
      end

      def self.free_job(job : Pointer(LibBlocking::Job)) : Nil
        counters = job.value.counters
        wipe(job.value.in_ptr, job.value.in_len)
        wipe(job.value.out_ptr, job.value.out_len)
        LibC.free(job.value.in_ptr.as(Void*)) unless job.value.in_ptr.null?
        LibC.free(job.value.out_ptr.as(Void*)) unless job.value.out_ptr.null?
        LibC.free(job.as(Void*))
        count(counters, 1)
      end

      # A write the compiler may not drop, for memory that held a secret.
      def self.wipe(pointer : Pointer(UInt8), size : Int32) : Nil
        return if pointer.null? || size <= 0
        Intrinsics.memset(pointer.as(Void*), 0_u8, UInt64.new(size), true)
      end

      # The work functions as the pool takes them.
      PASSWD      = ->work_passwd(LibBlocking::Job*)
      GROUPS      = ->work_groups(LibBlocking::Job*)
      GROUP_NAMES = ->work_group_names(LibBlocking::Job*)
      GROUP_ID    = ->work_group_id(LibBlocking::Job*)
      REALPATH    = ->work_realpath(LibBlocking::Job*)
      EXISTS      = ->work_exists(LibBlocking::Job*)
      {% if flag?(:linux) %}
        SHADOW = ->work_shadow(LibBlocking::Job*)
      {% end %}

      def self.allocate(size : Int32) : Pointer(UInt8)
        LibC.malloc(LibC::SizeT.new(size)).as(UInt8*)
      end

      def self.set_output(job : Pointer(LibBlocking::Job), pointer : Pointer(UInt8), size : Int32) : Nil
        job.value.out_ptr = pointer
        job.value.out_len = size
      end

      # The process-wide pool (with its reserved helpers), and the replacement a
      # spec may put in its place.
      @@pool : Pool? = nil

      def self.pool : Pool
        @@pool ||= Pool.new(reserved: RESERVED_HELPERS)
      end

      def self.pool=(pool : Pool) : Pool
        @@pool = pool
      end

      # Sleeps `span`, but ends early when `closed` turns true, so that a wait
      # on the fiber cannot outlive the connection (a deadline or an eviction
      # closes its socket).
      def self.nap(span : Time::Span, closed : Proc(Bool)) : Nil
        deadline = Time.instant + span
        loop do
          remaining = deadline - Time.instant
          return if remaining <= Time::Span.zero || closed.call
          sleep({remaining, TICK}.min)
        end
      end

      # The outcome's data, or the Failure that refuses the login. The line for
      # the log is rate limited, because a peer chooses when this happens.
      def self.require_done(outcome : Outcome, what : String, subject : String) : Outcome
        return outcome if outcome.done?
        reason = case outcome.result
                 in .timed_out?   then "timed out"
                 in .cancelled?   then "was cancelled, the connection is gone"
                 in .busy?        then "was not started, its helpers stayed busy"
                 in .key_blocked? then "was not started, an earlier one for it is still stuck"
                 in .unavailable? then "could not be started"
                 in .too_long?    then "has a name too long to look up"
                 in .done?        then "finished"
                 end
        if line = FAILURE_LOG.line("#{what}:#{outcome.result}", "Refusing a login: the #{what} for #{Sanitize.text(subject)} #{reason}", forensic: true)
          Logger.error(line)
        end
        raise Failure.new("#{what} #{reason}")
      end

      # --- Work functions. Each reads job.in_ptr and sets job.out_ptr and
      # job.status; none may raise or allocate Crystal memory.

      # in: the name. out: uid, gid (UInt32 each), then name, home and shell as
      # NUL-terminated strings, empty when absent. status 0 found, -1 no such
      # user, otherwise the errno.
      def self.work_passwd(job : Pointer(LibBlocking::Job)) : Nil
        size = 16384
        buffer = allocate(size)
        if buffer.null?
          job.value.status = Errno::ENOMEM.value
          return
        end
        passwd = uninitialized LibC::Passwd
        result = Pointer(LibC::Passwd).null
        error = LibC.getpwnam_r(job.value.in_ptr.as(LibC::Char*), pointerof(passwd), buffer.as(LibC::Char*), LibC::SizeT.new(size), pointerof(result))
        if error != 0 || result.null?
          job.value.status = absent?(error) ? -1 : error
          LibC.free(buffer.as(Void*))
          return
        end

        name_len = c_length(passwd.pw_name)
        dir_len = c_length(passwd.pw_dir)
        shell_len = c_length(passwd.pw_shell)
        total = 8 &+ name_len &+ dir_len &+ shell_len &+ 3
        answer = allocate(total)
        if answer.null?
          job.value.status = Errno::ENOMEM.value
          LibC.free(buffer.as(Void*))
          return
        end
        answer.as(UInt32*)[0] = passwd.pw_uid.to_u32!
        answer.as(UInt32*)[1] = passwd.pw_gid.to_u32!
        cursor = answer + 8
        cursor = put_string(cursor, passwd.pw_name, name_len)
        cursor = put_string(cursor, passwd.pw_dir, dir_len)
        put_string(cursor, passwd.pw_shell, shell_len)
        set_output(job, answer, total)
        job.value.status = 0
        LibC.free(buffer.as(Void*))
      end

      # in: the user name; arg: its primary group. out: the group ids, as
      # UInt32 each. status 0, or -2 when they cannot be listed.
      def self.work_groups(job : Pointer(LibBlocking::Job)) : Nil
        size = 32
        while size <= 65_536
          groups = allocate(size &* 4)
          if groups.null?
            job.value.status = -2
            return
          end
          count = size
          if LibC.getgrouplist(job.value.in_ptr.as(LibC::Char*), LibC::GidT.new!(job.value.arg), groups.as(LibC::GidT*), pointerof(count)) >= 0
            count = size if count > size
            set_output(job, groups, count &* 4)
            job.value.status = 0
            return
          end
          LibC.free(groups.as(Void*))
          # A short buffer reports the size it needs; no growth means some other
          # failure.
          if count <= size
            job.value.status = -2
            return
          end
          size = count
        end
        job.value.status = -2
      end

      # in: group ids, UInt32 each. out: the names of the groups that have one,
      # NUL-terminated one after the other. status 0, or the errno of a lookup
      # that failed for another reason than a missing group.
      def self.work_group_names(job : Pointer(LibBlocking::Job)) : Nil
        names = LibBlocking::Names.new(text: allocate(256), used: 0, capacity: 256)
        if names.text.null?
          job.value.status = Errno::ENOMEM.value
          return
        end

        count = job.value.in_len // 4
        index = 0
        while index < count
          error = append_group_name(pointerof(names), job.value.in_ptr.as(UInt32*)[index])
          if error != 0
            LibC.free(names.text.as(Void*))
            job.value.status = error
            return
          end
          index &+= 1
        end
        set_output(job, names.text, names.used)
        job.value.status = 0
      end

      # Adds the name of group `gid` to `names`, none for a group that does not
      # exist. Returns 0 or an errno.
      private def self.append_group_name(names : Pointer(LibBlocking::Names), gid : UInt32) : Int32
        size = 1024
        buffer = allocate(size)
        return Errno::ENOMEM.value if buffer.null?
        group = uninitialized LibC::Group
        result = Pointer(LibC::Group).null
        error = 0
        loop do
          error = LibC.getgrgid_r(LibC::GidT.new!(gid), pointerof(group), buffer.as(LibC::Char*), LibC::SizeT.new(size), pointerof(result))
          break unless error == Errno::ERANGE.value && size < 1_048_576
          LibC.free(buffer.as(Void*))
          size = size &* 2
          buffer = allocate(size)
          return Errno::ENOMEM.value if buffer.null?
        end

        # Only a clean "not found" (0 and no result) is a group without a name.
        # ENOENT and the like also come from a name service that is down, and
        # skipping the group then would step around a DenyGroups entry.
        error = push_name(names, group.gr_name) if error == 0 && !result.null?
        LibC.free(buffer.as(Void*))
        error
      end

      # The collected group-name buffer stops growing here. Growing past it
      # refuses with ENOMEM instead of wrapping: the old `needed &* 2` wrapped
      # negative past ~1 GiB and LibC::SizeT.new raised inside the helper. No
      # real set of group names comes near this.
      MAX_NAMES_BYTES = 64 * 1024 * 1024

      # One name is at most this long in the buffers these lookups use:
      # getgrgid_r caps a group entry at 1 MiB. c_length saturates there rather
      # than let a longer string overflow the Int32 lengths or raise.
      MAX_NAME_LEN = 1_048_576

      # The capacity to grow the names buffer to when `needed` bytes must fit,
      # or 0 when that is past MAX_NAMES_BYTES and the caller must refuse with
      # ENOMEM. The growth doubles but stops at MAX_NAMES_BYTES, so the result
      # is never negative (the old `needed &* 2` wrapped past ~1 GiB and
      # LibC::SizeT.new raised inside the helper). `needed` is at most
      # MAX_NAMES_BYTES + MAX_NAME_LEN here, well under Int32::MAX, so even the
      # doubled value cannot overflow.
      def self.grow_capacity(needed : Int32) : Int32
        return 0 if needed > MAX_NAMES_BYTES
        needed > (MAX_NAMES_BYTES >> 1) ? MAX_NAMES_BYTES : needed &* 2
      end

      private def self.push_name(names : Pointer(LibBlocking::Names), name : Pointer(UInt8)) : Int32
        length = c_length(name)
        needed = names.value.used &+ length &+ 1
        if needed > names.value.capacity
          capacity = grow_capacity(needed)
          return Errno::ENOMEM.value if capacity == 0
          grown = LibC.realloc(names.value.text.as(Void*), LibC::SizeT.new(capacity)).as(UInt8*)
          return Errno::ENOMEM.value if grown.null?
          names.value.text = grown
          names.value.capacity = capacity
        end
        put_string(names.value.text + names.value.used, name, length)
        names.value.used = needed
        0
      end

      # The errors getpwnam_r and its kin give for a name that is not there.
      private def self.absent?(error : Int32) : Bool
        error == 0 || error == Errno::ENOENT.value || error == Errno::ESRCH.value ||
          error == Errno::EBADF.value || error == Errno::EPERM.value
      end

      # in: a group name. out: its id, as a UInt32. status 0, -1 when there is no
      # such group, otherwise the errno.
      def self.work_group_id(job : Pointer(LibBlocking::Job)) : Nil
        size = 1024
        while size <= 1_048_576
          buffer = allocate(size)
          if buffer.null?
            job.value.status = Errno::ENOMEM.value
            return
          end
          group = uninitialized LibC::Group
          result = Pointer(LibC::Group).null
          error = LibC.getgrnam_r(job.value.in_ptr.as(LibC::Char*), pointerof(group), buffer.as(LibC::Char*), LibC::SizeT.new(size), pointerof(result))
          if error == 0 && !result.null?
            answer = allocate(4)
            if answer.null?
              job.value.status = Errno::ENOMEM.value
            else
              answer.as(UInt32*).value = group.gr_gid.to_u32!
              set_output(job, answer, 4)
              job.value.status = 0
            end
          elsif error == Errno::ERANGE.value
            LibC.free(buffer.as(Void*))
            size = size &* 2
            next
          else
            job.value.status = absent?(error) ? -1 : error
          end
          LibC.free(buffer.as(Void*))
          return
        end
        job.value.status = Errno::ERANGE.value
      end

      # in: the user name. out: expire day (Int64), then one byte for whether the
      # shadow password starts with "!". The hash itself never leaves this
      # function: its buffer is wiped before it is freed. status 0 found, -1 no
      # entry and no error, otherwise the errno.
      {% if flag?(:linux) %}
        def self.work_shadow(job : Pointer(LibBlocking::Job)) : Nil
          size = 16384
          buffer = allocate(size)
          if buffer.null?
            job.value.status = Errno::ENOMEM.value
            return
          end
          entry = uninitialized LibC::Spwd
          result = Pointer(LibC::Spwd).null
          error = LibC.getspnam_r(job.value.in_ptr.as(LibC::Char*), pointerof(entry), buffer.as(LibC::Char*), LibC::SizeT.new(size), pointerof(result))
          if result.null?
            job.value.status = error == 0 ? -1 : error
          else
            answer = allocate(16)
            if answer.null?
              job.value.status = Errno::ENOMEM.value
            else
              answer.as(Int64*)[0] = entry.sp_expire.to_i64!
              answer[8] = (!entry.sp_pwdp.null? && entry.sp_pwdp[0] == 33_u8) ? 1_u8 : 0_u8
              set_output(job, answer, 9)
              job.value.status = 0
            end
          end
          wipe(buffer, size)
          LibC.free(buffer.as(Void*))
        end
      {% end %}

      # in: a path. out: what realpath makes of it. status 0 or the errno.
      def self.work_realpath(job : Pointer(LibBlocking::Job)) : Nil
        resolved = LibC.realpath(job.value.in_ptr.as(LibC::Char*), Pointer(LibC::Char).null)
        if resolved.null?
          job.value.status = Errno.value.value
          return
        end
        set_output(job, resolved.as(UInt8*), c_length(resolved.as(UInt8*)))
        job.value.status = 0
      end

      # in: a path. out: one byte, 1 when the file is there. status 0 when the
      # stat settled: the byte says there, no byte means cleanly absent. Any
      # other status is the errno of a stat that failed, so the caller can tell
      # a missing file from one it could not read.
      def self.work_exists(job : Pointer(LibBlocking::Job)) : Nil
        buffer = uninitialized LibC::Stat
        if LibC.stat(job.value.in_ptr.as(LibC::Char*), pointerof(buffer)) == 0
          answer = allocate(1)
          if answer.null?
            job.value.status = Errno::ENOMEM.value
          else
            answer[0] = 1_u8
            set_output(job, answer, 1)
            job.value.status = 0
          end
        else
          error = Errno.value.value
          job.value.status = error == Errno::ENOENT.value ? 0 : error
        end
      end

      # The length of a NUL-terminated string as an Int32, saturating at
      # MAX_NAME_LEN so a length past it cannot overflow the Int32 lengths the
      # work functions add up, nor raise (the old `to_i32!` would). No name
      # these lookups return is this long: getgrgid_r caps a group entry at
      # 1 MiB, passwd fields live in a 16 KiB buffer, realpath in its own.
      def self.c_length(text : Pointer(UInt8)) : Int32
        return 0 if text.null?
        length = LibC.strlen(text.as(LibC::Char*))
        length > MAX_NAME_LEN ? MAX_NAME_LEN : length.to_i32
      end

      # Copies `length` bytes and a NUL; returns where the next string goes.
      private def self.put_string(into : Pointer(UInt8), text : Pointer(UInt8), length : Int32) : Pointer(UInt8)
        Intrinsics.memcpy(into.as(Void*), text.as(Void*), UInt64.new(length), false) if length > 0
        into[length] = 0_u8
        into + (length &+ 1)
      end
    end
  end
end
