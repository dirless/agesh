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

private def new_pool(max : Int32 = 4, timeout : Time::Span = 5.seconds, per_key : Int32 = 4, reserved : Int32 = 0) : AgeSh::Server::Blocking::Pool
  AgeSh::Server::Blocking::Pool.new(max, timeout, per_key, reserved)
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
private def call_async(pool, key : String, work, arg : Int64, timeout : Time::Span = 5.seconds, closed : Proc(Bool) = AgeSh::Server::Blocking::NEVER_CLOSED, local : Bool = false, subject : String? = nil)
  done = Channel(AgeSh::Server::Blocking::Outcome).new(1)
  spawn { done.send(pool.call(key, work, arg: arg, timeout: timeout, closed: closed, local: local, subject: subject)) }
  done
end

# Holds `count` helpers of `pool`, one per key "hold#{n}", until the gates open.
private def hold(pool, gates : Array(Gate), count : Int32, local : Bool = false) : Array(Channel(AgeSh::Server::Blocking::Outcome))
  pending = Array.new(count) { |index| call_async(pool, "hold#{index}", BlockingSpecWork::GATE, gates[index].read_fd.to_i64, local: local) }
  sleep 50.milliseconds
  pending
end

private def release(gates : Array(Gate), pending) : Nil
  gates.each(&.open)
  pending.each(&.receive)
end

private def alice_info : AgeSh::UserInfo
  AgeSh::UserInfo.new("alice", 1000_u32, 1001_u32, nil, nil)
end

# A passwd and a group file for "alice" (uid 1000, gid 1001, also in 10).
private def with_local_files(&)
  passwd = File.tempname("agesh-passwd")
  group = File.tempname("agesh-group")
  File.write(passwd, "root:x:0:0:::\nalice:x:1000:1001:::\n")
  File.write(group, "wheel:x:10:alice\nother:x:20:bob\n")
  begin
    yield AgeSh::Server::LocalAccounts::Passwd.new(passwd), AgeSh::Server::LocalAccounts::Groups.new(group)
  ensure
    File.delete?(passwd)
    File.delete?(group)
  end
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
    # Descriptors that earlier specs left to the collector would otherwise be
    # closed somewhere in here and change the count.
    GC.collect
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
    # Fewer is fine: that is a collection closing some other spec's.
    after = open_descriptors
    assert after <= before, "#{after - before} descriptors leaked"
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

  it "detaches its helpers, so an exited one leaves no thread behind" do
    pool = new_pool
    gate = Gate.new
    before = Dir.children("/proc/self/task").size
    done = call_async(pool, "a", BlockingSpecWork::GATE, gate.read_fd.to_i64)
    sleep 50.milliseconds
    gate.open
    done.receive
    500.times do
      break if Dir.children("/proc/self/task").size <= before
      sleep 10.milliseconds
    end
    assert Dir.children("/proc/self/task").size <= before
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

  describe "the reserved helpers" do
    it "keeps them from a call that is not for a local account, and gives them to one that is" do
      pool = new_pool(max: 5, reserved: 2)
      gates = Array.new(3) { Gate.new }
      pending = hold(pool, gates, 3)
      assert_equal 3, pool.busy_slots

      # Two helpers are free, and still no use to this call.
      refused = pool.call("name:stranger", BlockingSpecWork::NAP, arg: 1_i64, timeout: 60.milliseconds)
      assert refused.result.busy?
      assert_equal 3, pool.busy_slots
      assert_equal 3, pool.started

      assert pool.call("name:root", BlockingSpecWork::NAP, arg: 1_i64, timeout: 60.milliseconds, local: true).done?

      release(gates, pending)
      assert drained?(pool)
      gates.each(&.close)
    end

    it "gives a local call a general helper first" do
      pool = new_pool(max: 3, reserved: 2)
      gate = Gate.new
      pending = hold(pool, [gate], 1, local: true)

      # The one general helper is taken by the local call, so this one waits out
      # its timeout, while a local call still finds a reserved one.
      assert pool.call("name:x", BlockingSpecWork::NAP, arg: 1_i64, timeout: 60.milliseconds).result.busy?
      assert pool.call("name:y", BlockingSpecWork::NAP, arg: 1_i64, timeout: 60.milliseconds, local: true).done?

      release([gate], pending)
      assert drained?(pool)
      gate.close
    end

    it "lets one key hold at most two of them, and others still have theirs" do
      pool = new_pool(max: 7, reserved: 3)
      general = Array.new(4) { Gate.new }
      held = hold(pool, general, 4)

      mine = Array.new(2) { Gate.new }
      mine_pending = mine.map { |gate| call_async(pool, "uid:1000", BlockingSpecWork::GATE, gate.read_fd.to_i64, local: true) }
      sleep 50.milliseconds
      assert_equal 6, pool.busy_slots

      # A third would take the last reserved one; it is the key's fourth in all
      # (the per key limit is 4), but the lane's cap of 2 is what refuses it.
      assert pool.call("uid:1000", BlockingSpecWork::NAP, arg: 1_i64, timeout: 60.milliseconds, local: true).result.busy?
      assert pool.call("uid:1001", BlockingSpecWork::NAP, arg: 1_i64, timeout: 60.milliseconds, local: true).done?

      release(mine, mine_pending)
      release(general, held)
      assert drained?(pool)
      (general + mine).each(&.close)
    end

    it "gives the helper back, so the next local call finds it" do
      pool = new_pool(max: 3, reserved: 1)
      gates = Array.new(2) { Gate.new }
      pending = hold(pool, gates, 2)

      3.times { assert pool.call("uid:0", BlockingSpecWork::NAP, arg: 1_i64, timeout: 100.milliseconds, local: true).done? }
      assert_equal 2, pool.busy_slots

      release(gates, pending)
      assert drained?(pool)
      assert pool.call("name:z", BlockingSpecWork::NAP, arg: 1_i64).done?
      gates.each(&.close)
    end

    it "blocks a key whose earlier call is stuck in a reserved helper" do
      pool = new_pool(max: 3, reserved: 1)
      gates = Array.new(2) { Gate.new }
      pending = hold(pool, gates, 2)
      stuck = Gate.new

      assert pool.call("uid:0", BlockingSpecWork::GATE, arg: stuck.read_fd.to_i64, timeout: 60.milliseconds, local: true).result.timed_out?
      assert pool.call("uid:0", BlockingSpecWork::NAP, arg: 1_i64, timeout: 60.milliseconds, local: true).result.key_blocked?

      stuck.open
      release(gates, pending)
      assert drained?(pool)
      assert_equal pool.started, pool.freed
      (gates + [stuck]).each(&.close)
    end

    it "does not let lookups abandoned under a local name keep the account out" do
      pool = AgeSh::Server::Blocking::Pool.new(reserved: 4)
      gates = Array.new(4) { Gate.new }
      # Lookups of two known local names, as an unauthenticated peer would
      # drive them while a directory service hangs: all four give up and the
      # helpers stay stuck in the kernel.
      pending = [
        call_async(pool, "name:root", BlockingSpecWork::GATE, gates[0].read_fd.to_i64, timeout: 60.milliseconds, local: true),
        call_async(pool, "name:root", BlockingSpecWork::GATE, gates[1].read_fd.to_i64, timeout: 60.milliseconds, local: true),
        call_async(pool, "name:daemon", BlockingSpecWork::GATE, gates[2].read_fd.to_i64, timeout: 60.milliseconds, local: true),
        call_async(pool, "name:daemon", BlockingSpecWork::GATE, gates[3].read_fd.to_i64, timeout: 60.milliseconds, local: true),
      ]
      pending.each { |channel| assert channel.receive.result.timed_out? }
      assert_equal 4, pool.abandoned_slots

      # A local call for one of those names is still a local call: the
      # abandoned ones were other connections' spells of it, not a reason to
      # refuse the account itself, which finds a general helper here.
      assert pool.call("name:root", BlockingSpecWork::NAP, arg: 1_i64, timeout: 60.milliseconds, local: true).done?

      gates.each(&.open)
      assert drained?(pool)
      assert_equal pool.started, pool.freed
      gates.each(&.close)
    end

    it "counts the reserved lane's share per account, across the spellings of its keys" do
      pool = new_pool(max: 5, reserved: 3)
      general = Array.new(2) { Gate.new }
      held = hold(pool, general, 2)

      # Two keys of the same account (root, uid 0): its name lookup and its key
      # file read. The lane's share is the account's, not each key's.
      mine = Array.new(2) { Gate.new }
      first = call_async(pool, "name:root", BlockingSpecWork::GATE, mine[0].read_fd.to_i64, local: true, subject: "0")
      second = call_async(pool, "uid:0", BlockingSpecWork::GATE, mine[1].read_fd.to_i64, local: true, subject: "0")
      sleep 50.milliseconds
      assert_equal 4, pool.busy_slots

      # A third lookup of the account finds its share used, however the key is
      # spelled; another account still has its own.
      assert pool.call("name:root", BlockingSpecWork::NAP, arg: 1_i64, timeout: 60.milliseconds, local: true, subject: "0").result.busy?
      alice = Gate.new
      other = call_async(pool, "name:alice", BlockingSpecWork::GATE, alice.read_fd.to_i64, local: true, subject: "1000")
      sleep 50.milliseconds
      assert_equal 5, pool.busy_slots

      mine.each(&.open)
      first.receive
      second.receive
      alice.open
      assert other.receive.done?
      release(general, held)
      assert drained?(pool)
      (general + mine + [alice]).each(&.close)
    end

    it "is not there in a pool made without any" do
      pool = new_pool(max: 2)
      gates = Array.new(2) { Gate.new }
      pending = hold(pool, gates, 2)
      assert pool.call("name:root", BlockingSpecWork::NAP, arg: 1_i64, timeout: 60.milliseconds, local: true).result.busy?
      release(gates, pending)
      assert drained?(pool)
      gates.each(&.close)
    end

    it "is part of the process-wide pool" do
      pool = AgeSh::Server::Blocking.pool
      assert_equal AgeSh::Server::Blocking::MAX_HELPERS, pool.max_helpers
      assert_equal AgeSh::Server::Blocking::RESERVED_HELPERS, pool.reserved
      assert AgeSh::Server::Blocking::RESERVED_HELPERS > 0
    end

    it "lets a local account's passwd lookup through while strangers are refused" do
      me = System::User.find_by(id: LibC.getuid.to_s).username
      passwd = File.tempname("agesh-passwd")
      File.write(passwd, "#{me}:x:#{LibC.getuid}:#{LibC.getgid}:::\n")
      pool = new_pool(max: 3, timeout: 100.milliseconds, reserved: 1)
      gates = Array.new(2) { Gate.new }
      pending = hold(pool, gates, 2)
      begin
        accounts = AgeSh::Server::LocalAccounts::Passwd.new(passwd)
        found = AgeSh::UserInfo.lookup(me, pool: pool, accounts: accounts) || raise "no passwd entry"
        assert_equal me, found.username

        assert_raises(AgeSh::Server::Blocking::Failure) do
          AgeSh::UserInfo.lookup("agesh-no-such-user-#{Random.rand(1_000_000)}", pool: pool, accounts: accounts)
        end
      ensure
        release(gates, pending)
        File.delete?(passwd)
      end
      assert drained?(pool)
      gates.each(&.close)
    end
  end

  describe "the groups of a session while the name service hangs" do
    it "falls back to the local group file for a local account whose call timed out" do
      with_local_files do |passwd, groups|
        pool = new_pool(timeout: 100.milliseconds)
        buffer = IO::Memory.new
        previous = AgeSh::Logger.io
        AgeSh::Logger.io = buffer
        begin
          list = AgeSh::UserSession::GroupList.resolve_for_session(alice_info, pool: pool, work: BlockingSpecWork::HANG, accounts: passwd, groups: groups, log: AgeSh::Server::LogThrottle.new) || raise "no fallback"
          assert_equal [1001_u32, 10_u32], list.to_a.map(&.to_u32)
          assert_equal 1, pool.abandoned_slots
        ensure
          AgeSh::Logger.io = previous
        end
        assert_includes buffer.to_s, "local group file"
        assert drained?(pool)
      end
    end

    it "falls back when every general helper is busy, and never used a reserved one for it" do
      with_local_files do |passwd, groups|
        pool = new_pool(max: 3, timeout: 80.milliseconds, reserved: 1)
        gates = Array.new(2) { Gate.new }
        pending = hold(pool, gates, 2)
        list = AgeSh::UserSession::GroupList.resolve_for_session(alice_info, pool: pool, accounts: passwd, groups: groups) || raise "no fallback"
        assert_equal [1001_u32, 10_u32], list.to_a.map(&.to_u32)
        assert_equal 2, pool.busy_slots
        release(gates, pending)
        assert drained?(pool)
        gates.each(&.close)
      end
    end

    it "does not fall back for an account that is not the local one, name, uid or gid" do
      with_local_files do |passwd, groups|
        pool = new_pool(timeout: 60.milliseconds)
        [
          AgeSh::UserInfo.new("alice", 1000_u32, 1002_u32, nil, nil),
          AgeSh::UserInfo.new("alice", 1003_u32, 1001_u32, nil, nil),
          AgeSh::UserInfo.new("Alice", 1000_u32, 1001_u32, nil, nil),
          AgeSh::UserInfo.new("carol", 1004_u32, 1001_u32, nil, nil),
        ].each do |other|
          assert_nil AgeSh::UserSession::GroupList.resolve_for_session(other, pool: pool, work: BlockingSpecWork::HANG, accounts: passwd, groups: groups), other.username
        end
        assert drained?(pool)
      end
    end

    it "refuses when /etc/group cannot be read" do
      with_local_files do |passwd, _|
        pool = new_pool(timeout: 60.milliseconds)
        missing = AgeSh::Server::LocalAccounts::Groups.new("/nonexistent/agesh-group")
        assert_nil AgeSh::UserSession::GroupList.resolve_for_session(alice_info, pool: pool, work: BlockingSpecWork::HANG, accounts: passwd, groups: missing)
        assert drained?(pool)
      end
    end

    it "refuses when the call finished with an error" do
      with_local_files do |passwd, groups|
        pool = new_pool
        # NAP answers with status 7: getgrouplist saying it failed.
        assert_nil AgeSh::UserSession::GroupList.resolve_for_session(alice_info, pool: pool, work: BlockingSpecWork::NAP, accounts: passwd, groups: groups)
        assert drained?(pool)
      end
    end

    it "does not fall back when the connection went away" do
      with_local_files do |passwd, groups|
        pool = new_pool
        assert_nil AgeSh::UserSession::GroupList.resolve_for_session(alice_info, -> { true }, pool, BlockingSpecWork::HANG, passwd, groups)
        assert drained?(pool)
      end
    end

    it "does not fall back when the call answers" do
      me = System::User.find_by(id: LibC.getuid.to_s)
      info = AgeSh::UserInfo.lookup(me.username) || raise "no passwd entry"
      with_local_files do |passwd, groups|
        # Neither table names this account: an answer from the name service is used as is.
        list = AgeSh::UserSession::GroupList.resolve_for_session(info, accounts: passwd, groups: groups) || raise "not resolved"
        assert_includes list.to_a, info.gid
      end
    end

    it "is never used by the access policy, which stays fail-closed" do
      with_local_files do |passwd, groups|
        pool = new_pool(timeout: 60.milliseconds)
        # The session would get its groups here, the policy does not.
        assert AgeSh::UserSession::GroupList.resolve_for_session(alice_info, pool: pool, work: BlockingSpecWork::HANG, accounts: passwd, groups: groups)
        assert_nil AgeSh::Server::AccessPolicy.group_names(alice_info, pool: pool)
        assert drained?(pool)

        busy = new_pool(max: 1, timeout: 60.milliseconds)
        gate = Gate.new
        pending = hold(busy, [gate], 1)
        assert_nil AgeSh::Server::AccessPolicy.group_names(alice_info, pool: busy)
        refute_nil AgeSh::UserSession::GroupList.resolve_for_session(alice_info, pool: busy, accounts: passwd, groups: groups)
        release([gate], pending)
        assert drained?(busy)
        gate.close
      end
    end

    it "does not let a stuck getgrouplist block the key file read of the same account" do
      pool = new_pool(timeout: 80.milliseconds)
      assert_nil AgeSh::UserSession::GroupList.resolve(alice_info, pool: pool, work: BlockingSpecWork::HANG)
      assert_equal 1, pool.abandoned_slots

      # The key file of uid 1000 can still be read (it is not there, which is no refusal).
      refute AgeSh::AuthorizedKeys.authorized?("/nonexistent/.age/authorized_keys", spec_identity.public_key, 1000_u32, pool: pool, local: true)
      # A second getgrouplist for the account is the one that waits for the first.
      again = pool.call("groups:1000", BlockingSpecWork::NAP, arg: 1_i64, timeout: 60.milliseconds)
      assert again.result.key_blocked?
      assert drained?(pool)
    end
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

    it "charges the tty group lookup to the subject it is given" do
      pool = SubjectCapturingPool.new { |_| Bytes.empty }
      AgeSh::UserSession.tty_group_id(pool: pool, subject: "1000")
      lookup = pool.lookups.find(&.key.starts_with?("group:"))
      refute_nil lookup
      assert_equal "1000", lookup.try(&.subject)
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

  # PR-3: the group-name buffer of work_group_names grows by doubling, but it
  # must saturate and refuse instead of wrapping Int32. A helper's body cannot
  # let an exception unwind, so the OverflowError the old `needed &* 2` plus
  # LibC::SizeT.new raised would abort the process or poison a pool slot.
  describe "the group name buffer saturation" do
    it "doubles the capacity while there is room, and stops at the cap" do
      cap = AgeSh::Server::Blocking::MAX_NAMES_BYTES
      assert_equal 512, AgeSh::Server::Blocking.grow_capacity(256)
      assert_equal cap, AgeSh::Server::Blocking.grow_capacity(cap >> 1)
      assert_equal cap, AgeSh::Server::Blocking.grow_capacity(cap - 1)
    end

    it "refuses instead of wrapping once the buffer would outgrow the cap" do
      cap = AgeSh::Server::Blocking::MAX_NAMES_BYTES
      # Past the cap there is no capacity to hand back: the caller refuses with
      # ENOMEM before allocating anything.
      assert_equal 0, AgeSh::Server::Blocking.grow_capacity(cap + 1)
      # The values that made the old `needed &* 2` wrap negative and raise in
      # LibC::SizeT.new are refused too, not wrapped.
      assert_equal 0, AgeSh::Server::Blocking.grow_capacity((Int32::MAX // 2) + 1)
      assert_equal 0, AgeSh::Server::Blocking.grow_capacity(Int32::MAX)
    end

    it "never hands back a capacity that could wrap or raise in SizeT.new" do
      cap = AgeSh::Server::Blocking::MAX_NAMES_BYTES
      (1..26).each do |shift|
        needed = (cap >> shift) + 1
        capacity = AgeSh::Server::Blocking.grow_capacity(needed)
        assert capacity > 0, "needed=#{needed} gave #{capacity}"
        assert capacity >= needed, "needed=#{needed} gave #{capacity}"
        assert capacity <= cap, "needed=#{needed} gave #{capacity}"
        # The conversion that raised inside the helper when the capacity wrapped.
        assert_equal capacity.to_u64, LibC::SizeT.new(capacity).to_u64
      end
    end

    it "saturates a group name's length at the cap instead of raising" do
      len = AgeSh::Server::Blocking::MAX_NAME_LEN
      text = Bytes.new(len + 16, 'a'.ord.to_u8)
      text[len + 8] = 0_u8 # NUL-terminated; strlen is len + 8, past the cap
      assert_equal len, AgeSh::Server::Blocking.c_length(text.to_unsafe)
    end
  end

  # A pool that stalls every lookup on a pipe the spec opens, so a cancelled
  # wait can be told from a timeout: the pool's timeout is longer than any
  # assertion, and the wait only ends because `closed` turns true.
  private class GatePool < AgeSh::Server::Blocking::Pool
    getter gate : Gate

    def initialize(@gate : Gate)
      super(2, 30.seconds, 4)
    end

    def call(key : String, work : LibBlocking::Work, input : Bytes = Bytes.empty,
             arg : Int64 = 0_i64, arg2 : Int64 = 0_i64,
             closed : Proc(Bool) = AgeSh::Server::Blocking::NEVER_CLOSED,
             timeout : Time::Span = 30.seconds, local : Bool = false,
             subject : String? = nil) : AgeSh::Server::Blocking::Outcome
      super(key, BlockingSpecWork::GATE, Bytes.empty, arg: gate.read_fd.to_i64, closed: closed, local: local, subject: subject)
    end
  end

  describe "post-auth lookups give up when the connection goes away" do
    it "cancels the group list lookup of the access policy" do
      gate = Gate.new
      pool = GatePool.new(gate)
      gone = Atomic(Bool).new(false)
      spawn do
        sleep 100.milliseconds
        gone.set(true)
      end
      started = Time.instant
      assert_nil AgeSh::Server::AccessPolicy.group_names(alice_info, -> { gone.get }, pool)
      assert Time.instant - started < 2.seconds, "the lookup waited instead of cancelling"
      gate.open
      assert drained?(pool)
      gate.close
    end

    it "cancels the tty group lookup a shell session needs" do
      gate = Gate.new
      pool = GatePool.new(gate)
      gone = Atomic(Bool).new(false)
      spawn do
        sleep 100.milliseconds
        gone.set(true)
      end
      started = Time.instant
      assert_nil AgeSh::UserSession.tty_group_id(pool, closed: -> { gone.get })
      assert Time.instant - started < 2.seconds, "the lookup waited instead of cancelling"
      gate.open
      assert drained?(pool)
      gate.close
    end

    it "cancels the group list lookup a session child installs" do
      gate = Gate.new
      pool = GatePool.new(gate)
      gone = Atomic(Bool).new(false)
      spawn do
        sleep 100.milliseconds
        gone.set(true)
      end
      started = Time.instant
      assert_nil AgeSh::UserSession::GroupList.resolve_for_session(alice_info, -> { gone.get }, pool)
      assert Time.instant - started < 2.seconds, "the lookup waited instead of cancelling"
      gate.open
      assert drained?(pool)
      gate.close
    end

    {% if flag?(:linux) %}
      it "cancels the shadow lookup of the account policy" do
        gate = Gate.new
        pool = GatePool.new(gate)
        gone = Atomic(Bool).new(false)
        spawn do
          sleep 100.milliseconds
          gone.set(true)
        end
        started = Time.instant
        refusal = AgeSh::Server::AccountPolicy.shadow_refusal(
          "agesh-no-such-user", true, LibC::UidT.new(1000), false,
          -> { gone.get }, pool, root: false)
        assert Time.instant - started < 2.seconds, "the lookup waited instead of cancelling"
        assert_equal AgeSh::Server::AccountPolicy::UNKNOWN_REFUSAL, refusal
        gate.open
        assert drained?(pool)
        gate.close
      end

      it "cancels the shell resolution a command session needs" do
        dir = File.tempname("agesh-shells")
        Dir.mkdir(dir, 0o700)
        shell = File.join(dir, "bash")
        File.symlink("/bin/sh", shell)
        begin
          gate = Gate.new
          pool = GatePool.new(gate)
          gone = Atomic(Bool).new(false)
          spawn do
            sleep 100.milliseconds
            gone.set(true)
          end
          started = Time.instant
          refusal = AgeSh::Server::AccountPolicy.refusal(
            AgeSh::UserInfo.new("alice", 1000_u32, 1000_u32, "/", shell),
            true, "/nonexistent/agesh-nologin", true, -> { gone.get }, pool)
          assert Time.instant - started < 2.seconds, "the resolution waited instead of cancelling"
          assert_equal AgeSh::Server::AccountPolicy::COMMAND_REFUSAL, refusal
          # The nologin check and the shell resolution each left a helper
          # blocked on the gate; release both.
          gate.open
          gate.open
          assert drained?(pool)
          gate.close
        ensure
          File.delete?(shell)
          Dir.delete?(dir)
        end
      end
    {% end %}
  end

  # The spawn of a session runs the same lookups the policy does, so it takes
  # the connection's closed predicate too and refuses before the fork: a child
  # forked for a closed socket would run with nobody on either end of it. The
  # marker files below prove no child ran, for a forked one would exec the
  # command or shell and leave its marker behind.
  describe "no session is forked for a connection that is gone" do
    it "does not fork a command session for a closed connection" do
      dir = File.tempname("agesh-closed-exec")
      Dir.mkdir(dir, 0o700)
      mark = File.join(dir, "mark")
      begin
        info = AgeSh::UserInfo.new("agesh-closed", LibC.getuid, LibC.getgid, dir, "/bin/sh")
        started = Time.instant
        error = assert_raises(AgeSh::Error) do
          AgeSh::ExecSession.spawn_with_pipes(["/bin/touch", mark], info, closed: -> { true })
        end
        assert_includes error.message.to_s, AgeSh::UserSession::CONNECTION_CLOSED
        assert Time.instant - started < 2.seconds, "the spawn waited instead of aborting"
        sleep 300.milliseconds
        refute File.exists?(mark), "a child was forked for the closed connection"
      ensure
        File.delete?(mark)
        Dir.delete?(dir)
      end
    end

    it "does not fork a shell session for a closed connection" do
      dir = File.tempname("agesh-closed-shell")
      Dir.mkdir(dir, 0o700)
      mark = File.join(dir, "mark")
      shell = File.join(dir, "shell")
      begin
        File.write(shell, "#!/bin/sh\n: > #{mark}\n")
        File.chmod(shell, 0o755)
        info = AgeSh::UserInfo.new("agesh-closed", LibC.getuid, LibC.getgid, dir, shell)
        master_fd, slave_path = AgeSh::PTY.allocate
        begin
          error = assert_raises(AgeSh::Error) do
            AgeSh::UserSession.spawn_with_master(master_fd, slave_path, info, "dumb", 24_u32, 80_u32, closed: -> { true })
          end
          assert_includes error.message.to_s, AgeSh::UserSession::CONNECTION_CLOSED
        ensure
          LibC.close(master_fd)
        end
        sleep 300.milliseconds
        refute File.exists?(mark), "a child was forked for the closed connection"
      ensure
        File.delete?(shell)
        File.delete?(mark)
        Dir.delete?(dir)
      end
    end
  end
end
