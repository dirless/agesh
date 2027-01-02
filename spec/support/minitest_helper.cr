require "minitest/autorun"
require "../../src/agesh"

# Helper IO that reads from one stream and writes to another.
# Used to simulate bidirectional communication in tests.
class DuplexIO < IO
  def initialize(@input : IO, @output : IO)
  end

  def read(slice : Bytes)
    @input.read(slice)
  end

  def write(slice : Bytes) : Nil
    @output.write(slice)
  end

  def flush
    @output.flush
  end
end

# The reason a spec that must start a child process has to skip, or nil.
# RLIMIT_NPROC counts every thread of the user, not only the child's, so a
# busy account cannot start a child at all. Skipping says so, rather than
# failing the spec on a full process table. `room` is how many free threads
# the spec asks for, as a margin for the work it does itself.
def spec_fork_room_skip_reason(room : Int64 = 32) : String?
  limit = spec_fork_room_limit
  threads = 0_i64
  uid = LibC.getuid.to_s
  Dir.each_child("/proc") do |entry|
    next unless entry.each_char.all?(&.ascii_number?)
    status = File.read("/proc/#{entry}/status") rescue next
    next unless status.each_line.any? { |line| line == "Uid:\t#{uid}\t#{uid}\t#{uid}\t#{uid}" || line.starts_with?("Uid:\t#{uid}\t") }
    status.each_line do |line|
      threads += line.lchop("Threads:\t").to_i64 if line.starts_with?("Threads:\t")
    end
  end
  if threads + room < limit
    nil
  else
    "needs thread room under RLIMIT_NPROC: this user has #{threads} threads of #{limit}"
  end
end

# The thread ceiling a fork a spec makes is measured against: the smaller of
# the real RLIMIT_NPROC of the spec process (read with LibC.getrlimit) and the
# cap every session child is held to (UserSession::RLIMIT_NPROC_MAX, read from
# the server code so the check and the server cannot drift apart). The child's
# forks — the cat and sleep an e2e script runs — are counted against its cap
# however generous the system limit is, so a machine with the common 128 K or
# unlimited limit still binds at the cap; a machine whose real limit is below
# the cap binds at that. RLIM_INFINITY (~0 on a 64-bit platform, greater than
# Int64::MAX) leaves no system ceiling, so the cap is the only limit, and a
# failed getrlimit is treated the same way.
private def spec_fork_room_limit : Int64
  cap = AgeSh::UserSession::RLIMIT_NPROC_MAX.to_i64
  rlim = uninitialized LibC::Rlimit
  return cap unless LibC.getrlimit(LibC::RLIMIT_NPROC, pointerof(rlim)) == 0
  raw = rlim.rlim_cur
  return cap if raw > Int64::MAX.to_u64
  cur = raw.to_i64
  cur < cap ? cur : cap
end

# Runs `block` with the log captured at INFO. Before the previous log is put
# back, the capture is given a chance to drain: a server-side connection
# fiber writes its last lines (error, closed, penalty) when its client goes
# away, and a line written after the spec ends lands in the log capture of
# whichever test runs next, which is how a log-count assertion in a later
# spec fails at random. The wait ends once the log has stopped growing.
def spec_quiesced_log(& : IO::Memory ->) : Nil
  io = IO::Memory.new
  previous_io, previous_level = AgeSh::Logger.io, AgeSh::Logger.level
  AgeSh::Logger.io = io
  AgeSh::Logger.level = AgeSh::Logger::INFO
  begin
    yield io
  ensure
    stable_for = 0.milliseconds
    lines = -1
    deadline = Time.instant + 5.seconds
    while Time.instant < deadline && stable_for < 150.milliseconds
      sleep 25.milliseconds
      current = io.to_s.lines.size
      if current == lines
        stable_for += 25.milliseconds
      else
        stable_for = 0.milliseconds
        lines = current
      end
    end
    AgeSh::Logger.io = previous_io
    AgeSh::Logger.level = previous_level
  end
end

# A fresh post-quantum host key in memory, so a spec never reads or writes
# ~/.age/host_key.
def spec_host_key : AgeSh::Server::HostKey::Key
  seed = Random::Secure.random_bytes(32)
  begin
    AgeSh::Server::HostKey::Key.from_seed(seed)
  ensure
    Age::Secure.zeroize(seed)
  end
end

# A fresh post-quantum client identity in memory, so a spec never reads or
# writes ~/.age/identity.
def spec_identity : AgeSh::Client::Identity
  secret, _ = AgeSh::Crypto::PQKey.generate
  seed = AgeSh::Crypto::PQKey.parse_secret(secret)
  begin
    private_key = AgeSh::Crypto::PQKey.expand(seed)
    public_bytes = private_key.public_key
    AgeSh::Client::Identity.new(AgeSh::Crypto::PQKey.public_key_string(public_bytes), public_bytes, private_key)
  ensure
    Age::Secure.zeroize(seed)
  end
end

# The public key of a classical X25519 age keypair, which agesh refuses.
def spec_classical_public_key : String
  Age.keygen.public_key.value
end

# A 4-byte big-endian frame header announcing `length` bytes and nothing more.
def spec_frame_header(length : UInt32) : Bytes
  header = Bytes.new(AgeSh::Framer::FRAME_HEADER_SIZE)
  IO::ByteFormat::BigEndian.encode(length, header)
  header
end

# One wire frame (header and payload) for `payload`.
def spec_wire_frame(payload : Bytes) : Bytes
  io = IO::Memory.new
  AgeSh::Framer.write_message(io, payload)
  io.to_slice.dup
end

# `prefix` followed by an oversized header and no payload, as a stream a reader
# can consume. A reader that tried to take the announced payload would hit EOF.
def spec_stream_with_header(prefix : Bytes, length : UInt32) : IO::Memory
  io = IO::Memory.new
  io.write(prefix)
  io.write(spec_frame_header(length))
  io.rewind
  io
end

# A `Blocking::Pool` stand-in that records the subject every lookup is charged
# to instead of running it, and answers each lookup from the block it was given.
# It lets a policy decision be driven, and its subject propagation checked,
# without the real name service: the block sees the lookup key and returns the
# bytes the helper would have answered.
class SubjectCapturingPool < AgeSh::Server::Blocking::Pool
  record Lookup, key : String, local : Bool, subject : String?

  @lookups : Array(Lookup)
  @answer : String -> Bytes

  def initialize(&answer : String -> Bytes)
    super(1, 1.second, 1)
    @lookups = [] of Lookup
    @answer = answer
  end

  def lookups : Array(Lookup)
    @lookups
  end

  def call(key : String, work : LibBlocking::Work, input : Bytes = Bytes.empty,
           arg : Int64 = 0_i64, arg2 : Int64 = 0_i64,
           closed : Proc(Bool) = AgeSh::Server::Blocking::NEVER_CLOSED,
           timeout : Time::Span = 1.second, local : Bool = false,
           subject : String? = nil) : AgeSh::Server::Blocking::Outcome
    @lookups << Lookup.new(key, local, subject)
    AgeSh::Server::Blocking::Outcome.new(AgeSh::Server::Blocking::Result::Done, 0, @answer.call(key))
  end
end
