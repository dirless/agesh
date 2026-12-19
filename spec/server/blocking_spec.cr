require "system/user"
require "system/group"
require "../support/minitest_helper"

lib LibC
  fun alarm(seconds : UInt) : UInt
end

# Work functions for the pool, written the way a helper's must be: raw libc
# calls only. Sleeping stands for a slow name service, a read on a pipe for one
# that never answers until the spec lets it.
module BlockingSpecWork
  # arg: milliseconds to sleep.
  def self.nap(job : LibBlocking::Job*) : Nil
    request = LibC::Timespec.new(tv_sec: job.value.arg // 1000, tv_nsec: (job.value.arg % 1000) * 1_000_000)
    LibC.nanosleep(pointerof(request), Pointer(LibC::Timespec).null)
    job.value.status = 7
  end

  # arg: a descriptor to read one byte from, which blocks until the spec writes.
  def self.gate(job : LibBlocking::Job*) : Nil
    byte = uninitialized UInt8
    LibC.read(job.value.arg.to_i32, pointerof(byte).as(Void*), 1)
    job.value.status = 8
  end

  # A passwd record for "alice" whatever name is asked for, as a name service
  # that ignores case has it: uid and gid 1000, no home or shell.
  def self.alice(job : LibBlocking::Job*) : Nil
    answer = AgeSh::Server::Blocking.allocate(16)
    answer.as(UInt32*)[0] = 1000_u32
    answer.as(UInt32*)[1] = 1000_u32
    {97_u8, 108_u8, 105_u8, 99_u8, 101_u8, 0_u8, 0_u8, 0_u8}.each_with_index { |byte, index| answer[8 + index] = byte }
    AgeSh::Server::Blocking.set_output(job, answer, 16)
    job.value.status = 0
  end

  # Blocks for a second whatever it is asked, like open(2) on a hung home.
  def self.hang(job : LibBlocking::Job*) : Nil
    request = LibC::Timespec.new(tv_sec: 1, tv_nsec: 0)
    LibC.nanosleep(pointerof(request), Pointer(LibC::Timespec).null)
    job.value.status = 0
  end

  NAP   = ->nap(LibBlocking::Job*)
  HANG  = ->hang(LibBlocking::Job*)
  GATE  = ->gate(LibBlocking::Job*)
  ALICE = ->alice(LibBlocking::Job*)
end

# A pipe a blocked helper reads from. `open` lets one helper go.
private class Gate
  getter read_fd : Int32
  @write_fd : Int32

  def initialize
    fds = uninitialized LibC::Int[2]
    raise "pipe" if LibC.pipe2(fds, LibC::O_CLOEXEC) < 0
    @read_fd = fds[0]
    @write_fd = fds[1]
  end

  def open : Nil
    byte = 1_u8
    LibC.write(@write_fd, pointerof(byte).as(Void*), 1)
  end

  def close : Nil
    LibC.close(@read_fd)
    LibC.close(@write_fd)
  end
end

private def new_pool(max : Int32 = 4, timeout : Time::Span = 5.seconds, per_key : Int32 = 4) : AgeSh::Server::Blocking::Pool
  AgeSh::Server::Blocking::Pool.new(max, timeout, per_key)
end

# Waits until the helpers have all given their slots back.
private def drained?(pool : AgeSh::Server::Blocking::Pool) : Bool
  500.times do
    return true if pool.busy_slots == 0
    sleep 10.milliseconds
  end
  false
end

private def open_descriptors : Int32
  Dir.children("/proc/self/fd").size
end

# Runs a pool call on its own fiber.
private def call_async(pool, key : String, work, arg : Int64, timeout : Time::Span = 5.seconds, closed : Proc(Bool) = AgeSh::Server::Blocking::NEVER_CLOSED)
  done = Channel(AgeSh::Server::Blocking::Outcome).new(1)
  spawn { done.send(pool.call(key, work, arg: arg, timeout: timeout, closed: closed)) }
  done
end

describe AgeSh::Server::Blocking do
  it "lets other fibers run while a helper is blocked" do
    pool = new_pool
    gate = Gate.new
    done = call_async(pool, "a", BlockingSpecWork::GATE, gate.read_fd.to_i64)
    ticks = 0
    20.times do
      sleep 10.milliseconds
      ticks += 1
    end
    assert_equal 20, ticks
    assert_equal 1, pool.busy_slots

    gate.open
    outcome = done.receive
    assert outcome.done?
    assert_equal 8, outcome.status
    assert drained?(pool)
    gate.close
  end

  it "refuses a call that takes longer than its timeout and frees the late job once" do
    pool = new_pool
    gate = Gate.new
    started = Time.instant
    outcome = pool.call("a", BlockingSpecWork::GATE, arg: gate.read_fd.to_i64, timeout: 150.milliseconds)
    elapsed = Time.instant - started

    assert outcome.result.timed_out?
    assert elapsed >= 140.milliseconds
    assert elapsed < 2.seconds
    # The helper is still blocked, so the job and the slot are still its.
    assert_equal 1, pool.abandoned_slots
    assert_equal 1, pool.started
    assert_equal 0, pool.freed

    gate.open
    assert drained?(pool)
    assert_equal 1, pool.started
    assert_equal 1, pool.freed
    gate.close
  end

  it "holds at most one abandoned helper for a key" do
    pool = new_pool
    gate = Gate.new
    assert pool.call("mallory", BlockingSpecWork::GATE, arg: gate.read_fd.to_i64, timeout: 50.milliseconds).result.timed_out?

    # Her next login is refused at once, without a new thread.
    again = pool.call("mallory", BlockingSpecWork::NAP, arg: 1_i64)
    assert again.result.key_blocked?
    assert_equal 1, pool.started

    # Somebody else's is not.
    other = pool.call("alice", BlockingSpecWork::NAP, arg: 1_i64)
    assert other.done?

    gate.open
    assert drained?(pool)
    assert pool.call("mallory", BlockingSpecWork::NAP, arg: 1_i64).done?
    gate.close
  end

  it "limits the helpers that are alive and refuses a call when none is free" do
    pool = new_pool(max: 3)
    gates = Array.new(3) { Gate.new }
    pending = gates.map_with_index { |gate, index| call_async(pool, "key#{index}", BlockingSpecWork::GATE, gate.read_fd.to_i64) }
    sleep 50.milliseconds
    assert_equal 3, pool.busy_slots

    refused = pool.call("another", BlockingSpecWork::NAP, arg: 1_i64, timeout: 50.milliseconds)
    assert refused.result.busy?
    assert_equal 3, pool.started

    gates.each(&.open)
    pending.each { |done| assert done.receive.done? }
    assert drained?(pool)
    assert pool.call("another", BlockingSpecWork::NAP, arg: 1_i64).done?
    gates.each(&.close)
  end

  it "does not let one key hold more than its share of the helpers" do
    pool = new_pool(max: 8, per_key: 2)
    gates = Array.new(2) { Gate.new }
    pending = gates.map_with_index { |gate, _| call_async(pool, "uid:1000", BlockingSpecWork::GATE, gate.read_fd.to_i64) }
    sleep 50.milliseconds

    assert pool.call("uid:1000", BlockingSpecWork::NAP, arg: 1_i64, timeout: 50.milliseconds).result.busy?
    assert pool.call("uid:1001", BlockingSpecWork::NAP, arg: 1_i64).done?

    gates.each(&.open)
    pending.each(&.receive)
    assert drained?(pool)
    gates.each(&.close)
  end

  # Parallel logins of one account are normal (a deploy tool, several copies).
  it "makes a burst for one key take turns instead of refusing it" do
    pool = new_pool(max: 8, per_key: 2)
    pending = Array.new(12) { call_async(pool, "name:deploy", BlockingSpecWork::NAP, 10_i64) }
    pending.each { |done| assert done.receive.done? }
    assert drained?(pool)
    assert_equal 12, pool.freed
  end

  it "gives up when the connection goes away" do
    pool = new_pool
    gate = Gate.new
    gone = Atomic(Bool).new(false)
    spawn do
      sleep 100.milliseconds
      gone.set(true)
    end
    started = Time.instant
    outcome = pool.call("a", BlockingSpecWork::GATE, arg: gate.read_fd.to_i64, timeout: 30.seconds, closed: -> { gone.get })
    assert outcome.result.cancelled?
    assert Time.instant - started < 2.seconds

    gate.open
    assert drained?(pool)
    gate.close
  end

  it "frees every job once and leaks no descriptor when completion and timeout race" do
    pool = new_pool(max: 16)
    before = open_descriptors
    refused = 0
    300.times do |index|
      # A sleep and a timeout of the same few milliseconds: some calls finish
      # first, some give up first, some are decided by one swap.
      outcome = pool.call("race#{index}", BlockingSpecWork::NAP, arg: (index % 5).to_i64, timeout: ((index // 5) % 5 + 1).milliseconds)
      refused += 1 if outcome.result.busy? || outcome.result.key_blocked?
    end
    assert drained?(pool)

    assert_equal pool.started, pool.freed
    assert pool.started > 100
    assert_equal 300 - refused, pool.started
    assert_equal before, open_descriptors
  end

  it "lets a collection finish while a helper is blocked" do
    pool = new_pool
    gate = Gate.new
    done = call_async(pool, "a", BlockingSpecWork::GATE, gate.read_fd.to_i64)
    sleep 50.milliseconds
    assert_equal 1, pool.busy_slots

    # A thread the collector knew would have to answer its signal first. The
    # alarm ends the process if this hangs.
    LibC.alarm(30)
    GC.collect
    GC.collect
    LibC.alarm(0)

    gate.open
    assert done.receive.done?
    assert drained?(pool)
    gate.close
  end

  it "starts its helpers without the garbage collector's wrapper" do
    # Crystal's own threads go through GC_pthread_create, which registers them.
    # The pool calls libc's, so a helper is invisible to the collector; the
    # observable half of that is that helpers do not show in its thread count.
    pool = new_pool
    gate = Gate.new
    before = Dir.children("/proc/self/task").size
    done = call_async(pool, "a", BlockingSpecWork::GATE, gate.read_fd.to_i64)
    sleep 50.milliseconds
    assert_equal before + 1, Dir.children("/proc/self/task").size
    gate.open
    done.receive
    assert drained?(pool)
    gate.close
  end

  it "reports a name too long to be anyone's as such" do
    outcome = new_pool.call("x" * 300, BlockingSpecWork::NAP, arg: 1_i64)
    assert outcome.result.too_long?
  end

  it "sleeps for the span, and not past the closing of the connection" do
    started = Time.instant
    AgeSh::Server::Blocking.nap(100.milliseconds, AgeSh::Server::Blocking::NEVER_CLOSED)
    assert Time.instant - started >= 95.milliseconds

    started = Time.instant
    AgeSh::Server::Blocking.nap(30.seconds, -> { true })
    assert Time.instant - started < 1.second
  end

  it "wipes memory in a way the compiler may not drop" do
    memory = Bytes.new(16, 0xaa_u8)
    AgeSh::Server::Blocking.wipe(memory.to_unsafe, memory.size)
    assert_equal Bytes.new(16, 0_u8), memory
  end

  describe "the lookups" do
    it "finds the account the system knows, the way System::User does" do
      expected = System::User.find_by(id: LibC.getuid.to_s)
      found = AgeSh::UserInfo.lookup(expected.username) || raise "no passwd entry"
      assert_equal expected.username, found.username
      assert_equal expected.id.to_u32, found.uid
      assert_equal expected.group_id.to_u32, found.gid
      assert_equal expected.home_directory, found.home
      assert_equal expected.shell, found.shell
    end

    # SSSD and winbind can find "alice" when asked for "ALICE".
    it "names the account as its record does, not as the client spelled it" do
      info = AgeSh::UserInfo.lookup("ALICE", work: BlockingSpecWork::ALICE) || raise "not found"

      assert_equal "alice", info.username
      assert_nil info.home
      policy = AgeSh::Server::AccessPolicy.new(deny_users: ["alice"])
      refute_nil policy.denial(info) { [] of String }
    end

    it "reports an unknown account as none" do
      assert_nil AgeSh::UserInfo.lookup("agesh-no-such-user-#{Random.rand(1_000_000)}")
    end

    it "refuses a lookup that cannot finish instead of waiting" do
      stuck = new_pool(timeout: 100.milliseconds)
      gate = Gate.new
      outcome = stuck.call("name:a", BlockingSpecWork::GATE, arg: gate.read_fd.to_i64)
      assert outcome.result.timed_out?
      error = assert_raises(AgeSh::Server::Blocking::Failure) do
        AgeSh::Server::Blocking.require_done(outcome, "passwd lookup", "a")
      end
      assert_includes error.message.to_s, "timed out"
      gate.open
      assert drained?(stuck)
      gate.close
    end

    it "finds the id of the tty group the way System::Group does" do
      expected = System::Group.find_by?(name: "tty").try(&.id.to_u32)
      assert_equal expected, AgeSh::UserSession.tty_group_id
    end

    it "resolves the group names of an account" do
      info = AgeSh::UserInfo.lookup(System::User.find_by(id: LibC.getuid.to_s).username) || raise "no passwd entry"
      names = AgeSh::Server::AccessPolicy.group_names(info) || raise "groups not resolved"
      assert_includes names, System::Group.find_by(id: info.gid.to_s).name
    end

    it "reads the key file of a home on a mount that hangs as a refusal, not a stall" do
      stuck = new_pool(timeout: 150.milliseconds)
      started = Time.instant
      assert_raises(AgeSh::Server::Blocking::Failure) do
        AgeSh::AuthorizedKeys.authorized?("/nonexistent/.age/authorized_keys", spec_identity.public_key, 0_u32, pool: stuck, work: BlockingSpecWork::HANG)
      end
      assert Time.instant - started < 900.milliseconds
      assert_equal 1, stuck.abandoned_slots
      assert drained?(stuck)
    end
  end

  describe "the thread that forks a session" do
    {% if flag?(:linux) && (flag?(:x86_64) || flag?(:aarch64)) %}
      it "is not recognised as the main thread from another one, and says so once" do
        buffer = IO::Memory.new
        previous = AgeSh::Logger.io
        AgeSh::Logger.io = buffer
        result = nil
        log = AgeSh::Server::LogThrottle.new(60.seconds)
        begin
          Thread.new { result = AgeSh::UserSession.main_thread? }.join
          # Throttled: a second call is silent.
          Thread.new do
            AgeSh::UserSession.check_forking_thread(log)
            AgeSh::UserSession.check_forking_thread(log)
          end.join
        ensure
          AgeSh::Logger.io = previous
        end
        assert_equal false, result
        assert_equal 1, buffer.to_s.scan("other than the main one").size
      end
    {% end %}
  end
end
