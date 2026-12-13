require "../support/minitest_helper"

# Randomized robustness corpus for the wire parser.
#
# Everything a peer sends before authentication is attacker-controlled, so a
# decoder that raises anything other than `AgeSh::Error` is a crash a caller has
# no way to handle: the pre-session handlers rescue that error type, and the
# connection is already lost by the time a blanket rescue could catch anything
# else. Accepting hostile input is not a failure here; leaking an exception is.
#
# The corpus is seeded, so a failure reproduces from the printed input. Raise
# the corpus size with `AGESH_FUZZ_ITERATIONS`, for example
# `AGESH_FUZZ_ITERATIONS=20000 crystal spec spec/protocol/fuzz_spec.cr`.

private FUZZ_SEED       = 0x61676573685f6675_u64 # "agesh_fu"
private FUZZ_ITERATIONS = (ENV["AGESH_FUZZ_ITERATIONS"]? || "250").to_i
private FUZZ_MAX_SIZE   = 512
private FUZZ_PRINT_SIZE =  96

private def fuzz_bytes(rng : Random, max_size : Int32 = FUZZ_MAX_SIZE) : Bytes
  Bytes.new(rng.rand(max_size + 1)) { rng.rand(256).to_u8! }
end

# The first bytes of a sample, so a failure names the input that produced it.
private def fuzz_hex(data : Bytes) : String
  data[0, {data.size, FUZZ_PRINT_SIZE}.min].hexstring
end

# Every message decoder, paired with a name for the failure message. Each one
# is exercised on its own so a hostile sample reaches all of them rather than
# stopping at the first decoder that rejects it.
private def fuzz_decoders : Array(Tuple(String, Proc(Bytes, Nil)))
  [
    {"read_version", ->(data : Bytes) { AgeSh::Messages.read_version(data); nil }},
    {"read_key_exchange", ->(data : Bytes) { AgeSh::Messages.read_key_exchange(data); nil }},
    {"read_host_key", ->(data : Bytes) { AgeSh::Messages.read_host_key(data); nil }},
    {"read_host_challenge", ->(data : Bytes) { AgeSh::Messages.read_host_challenge(data); nil }},
    {"read_host_confirm", ->(data : Bytes) { AgeSh::Messages.read_host_confirm(data); nil }},
    {"read_auth_request", ->(data : Bytes) { AgeSh::Messages.read_auth_request(data); nil }},
    {"read_auth_challenge", ->(data : Bytes) { AgeSh::Messages.read_auth_challenge(data); nil }},
    {"read_auth_response", ->(data : Bytes) { AgeSh::Messages.read_auth_response(data); nil }},
    {"read_auth_result", ->(data : Bytes) { AgeSh::Messages.read_auth_result(data); nil }},
    {"read_session_setup", ->(data : Bytes) { AgeSh::Messages.read_session_setup(data); nil }},
    {"read_session_ready", ->(data : Bytes) { AgeSh::Messages.read_session_ready(data); nil }},
    {"read_exec_setup", ->(data : Bytes) { AgeSh::Messages.read_exec_setup(data); nil }},
  ]
end

# Runs every decoder over `data`, failing if anything but `AgeSh::Error` escapes.
private def expect_decoders_clean(data : Bytes) : Nil
  fuzz_decoders.each do |name, decode|
    decode.call(data)
  rescue AgeSh::Error
    nil # the documented outcome for hostile input
  rescue ex
    raise RuntimeError.new("#{name} leaked #{ex.class} on #{fuzz_hex(data)}: #{ex.message}", ex)
  end
end

# One well-formed message per writer, used as the base for mutations. Values are
# arbitrary: the codecs only care about lengths and type bytes.
private def fuzz_valid_messages : Array(Bytes)
  key = Bytes.new(32)
  message = Bytes.new(32)
  ek = Bytes.new(1216)
  [
    AgeSh::Messages.write_version,
    AgeSh::Messages.write_key_exchange(ek, key),
    AgeSh::Messages.write_host_key(Bytes.new(1120), ek),
    AgeSh::Messages.write_host_challenge(Bytes.new(1120), Bytes.new(48)),
    AgeSh::Messages.write_host_confirm(message),
    AgeSh::Messages.write_auth_request("alice", "age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"),
    AgeSh::Messages.write_auth_challenge(key, message),
    AgeSh::Messages.write_auth_response(message),
    AgeSh::Messages.write_auth_result(true, "", message),
    AgeSh::Messages.write_auth_result(false, "rejected"),
    AgeSh::Messages.write_session_setup("xterm-256color", 24_u32, 80_u32, {"A" => "b", "C" => "d"}),
    AgeSh::Messages.write_session_ready(true),
    AgeSh::Messages.write_session_ready(false, "no such user"),
    AgeSh::Messages.write_exec_setup(["ls", "-l", "/tmp"], {"A" => "b"}),
  ]
end

# A mangled copy of a valid message: what a hostile or desynchronized peer looks
# like. Flips and splices reach the length-prefixed fields, truncation reaches
# the short-read paths, and the 0xFFFF overwrite aims at a count field.
private def fuzz_mutate(rng : Random, data : Bytes) : Bytes
  return data.dup if data.empty?

  mutated = data.dup
  case rng.rand(6)
  when 0
    (1 + rng.rand(8)).times do
      mutated[rng.rand(mutated.size)] ^= (1_u8 << rng.rand(8))
    end
    mutated
  when 1
    mutated[0, rng.rand(mutated.size + 1)]
  when 2
    io = IO::Memory.new
    io.write(mutated)
    io.write(fuzz_bytes(rng, 64))
    io.to_slice
  when 3
    start = rng.rand(mutated.size)
    length = {1 + rng.rand(32), mutated.size - start}.min
    length.times { |i| mutated[start + i] = rng.rand(256).to_u8! }
    mutated
  when 4
    if mutated.size >= 4
      position = rng.rand(mutated.size - 3)
      IO::ByteFormat::BigEndian.encode(0xFFFF_u16, mutated[position, 2])
    end
    mutated
  else
    half = mutated.size // 2
    Bytes.new(mutated.size + half) do |i|
      i < mutated.size ? mutated[i] : mutated[i - mutated.size]
    end
  end
end

# Framing is the first thing an unauthenticated peer drives, so a hostile length
# header must be an `AgeSh::Error` and never an OverflowError from narrowing it.
private def expect_framer_clean(stream : Bytes) : Nil
  begin
    AgeSh::Framer.read_message(IO::Memory.new(stream))
  rescue AgeSh::Error
    nil
  rescue ex
    raise RuntimeError.new("Framer.read_message leaked #{ex.class} on #{fuzz_hex(stream)}: #{ex.message}", ex)
  end
  nil
end

# The data channel reads framed, encrypted records. Random bytes can only fail
# authentication, but they must fail as `AgeSh::Error`: the receive loops depend
# on that to tell a record error from a clean end of stream.
private def expect_record_reader_clean(stream : Bytes) : Nil
  transport = AgeSh::Transport::Session.new(Bytes.new(32), AgeSh::Transport::Role::Server)
  dst = Bytes.new(AgeSh::Constants::MAX_RECORD_SIZE)
  begin
    AgeSh::RecordReader.new(transport, IO::Memory.new(stream)).next(dst)
  rescue AgeSh::Error
    nil
  rescue ex
    raise RuntimeError.new("RecordReader#next leaked #{ex.class} on #{fuzz_hex(stream)}: #{ex.message}", ex)
  end
  nil
end

describe "wire parser hostile input" do
  it "rejects random bytes in every decoder with AgeSh::Error only" do
    rng = Random.new(FUZZ_SEED)
    FUZZ_ITERATIONS.times do
      expect_decoders_clean(fuzz_bytes(rng))
    end
  end

  it "survives mutations of every well-formed message without leaking an exception" do
    rng = Random.new(FUZZ_SEED + 1)
    messages = fuzz_valid_messages
    FUZZ_ITERATIONS.times do
      message = messages[rng.rand(messages.size)]
      expect_decoders_clean(fuzz_mutate(rng, message))
    end
  end

  it "rejects random framing with AgeSh::Error only" do
    rng = Random.new(FUZZ_SEED + 2)
    FUZZ_ITERATIONS.times do
      expect_framer_clean(fuzz_bytes(rng))
    end
  end

  it "rejects mutations of a valid frame with AgeSh::Error only" do
    rng = Random.new(FUZZ_SEED + 3)
    frame = IO::Memory.new
    AgeSh::Framer.write_message(frame, Bytes.new(8) { rng.rand(256).to_u8! })
    valid = frame.to_slice
    FUZZ_ITERATIONS.times do
      expect_framer_clean(fuzz_mutate(rng, valid))
    end
  end

  it "rejects random record streams with AgeSh::Error only" do
    rng = Random.new(FUZZ_SEED + 4)
    FUZZ_ITERATIONS.times do
      expect_record_reader_clean(fuzz_bytes(rng))
    end
  end

  it "rejects mutations of a valid record with AgeSh::Error only" do
    rng = Random.new(FUZZ_SEED + 5)
    sender = AgeSh::Transport::Session.new(Bytes.new(32), AgeSh::Transport::Role::Client)
    stream = IO::Memory.new
    AgeSh::Framer.write_frame(stream, sender.send_frame(AgeSh::Constants::TAG_DATA, "payload".to_slice))
    valid = stream.to_slice
    FUZZ_ITERATIONS.times do
      expect_record_reader_clean(fuzz_mutate(rng, valid))
    end
  end
end
