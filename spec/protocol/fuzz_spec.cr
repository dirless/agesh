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
    AgeSh::Messages.write_auth_request("alice", "age1pq1" + "q" * 1952),
    AgeSh::Messages.write_auth_challenge(Bytes.new(1120), Bytes.new(80)),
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

# A message of `type` near `size`: exactly that size, one or two bytes off, or
# far from it, with the type byte sometimes replaced by a random one.
private def fuzz_sized(rng : Random, type : UInt8, size : Int32) : Bytes
  length = case rng.rand(4)
           when 0 then size
           when 1 then size + rng.rand(5) - 2
           when 2 then rng.rand(size * 2 + 2)
           else        size
           end
  length = 0 if length < 0
  data = Bytes.new(length) { rng.rand(256).to_u8! }
  data[0] = rng.rand(5) == 0 ? rng.rand(256).to_u8! : type unless data.empty?
  data
end

# The type byte and exact size of every fixed-size v12 message.
private def fuzz_shapes : Array(Tuple(UInt8, Int32))
  [
    {AgeSh::Constants::MSG_KEY_EXCHANGE, AgeSh::Messages::KEY_EXCHANGE_SIZE},
    {AgeSh::Constants::MSG_HOST_KEY, AgeSh::Messages::HOST_KEY_SIZE},
    {AgeSh::Constants::MSG_HOST_CHALLENGE, AgeSh::Messages::HOST_CHALLENGE_SIZE},
    {AgeSh::Constants::MSG_HOST_CONFIRM, AgeSh::Messages::HOST_CONFIRM_SIZE},
    {AgeSh::Constants::MSG_AUTH_CHALLENGE, AgeSh::Messages::AUTH_CHALLENGE_SIZE},
    {AgeSh::Constants::MSG_AUTH_RESPONSE, AgeSh::Messages::AUTH_RESPONSE_SIZE},
    {AgeSh::Constants::MSG_AUTH_RESULT, AgeSh::Messages::AUTH_RESULT_SUCCESS_SIZE},
  ]
end

# One framed handshake message: random at a message's size, or a valid X-Wing
# value of its own, so the drivers below get past the size checks and into the
# KEM and key schedule code.
private def fuzz_peer_message(rng : Random, type : UInt8, size : Int32, valid : Bytes? = nil) : Bytes
  message = fuzz_sized(rng, type, size)
  if valid && rng.rand(2) == 0
    message = valid.dup
    if rng.rand(2) == 0 && message.size > 4
      # Unreduced ML-KEM coefficient, or a zeroed X25519 share.
      rng.next_bool ? message[1, 2].fill(0xFF_u8) : message[message.size - 32, 32].fill(0_u8)
    end
  end
  # Frame it by hand: the writer refuses sizes above the frame cap.
  io = IO::Memory.new
  io.write(spec_frame_header(message.size.to_u32))
  io.write(message)
  io.to_slice.dup
end

# Runs `block`, which must raise only AgeSh::Error (or succeed).
private def expect_only_protocol_error(what : String, sample : Bytes, &) : Nil
  yield
rescue AgeSh::Error
  nil
rescue ex
  raise RuntimeError.new("#{what} leaked #{ex.class} on #{fuzz_hex(sample)}: #{ex.message}", ex)
end

# `Handshake.server` fed a hostile client: hostile key exchange, then a hostile
# host challenge, over a stream that is closed after them.
private def fuzz_handshake_server(rng : Random, host_key : AgeSh::Server::HostKey::Key, ek : Bytes) : Nil
  input = IO::Memory.new
  input.write(spec_wire_frame(AgeSh::Messages.write_version))
  valid_exchange = AgeSh::Messages.write_key_exchange(ek, Bytes.new(32, 1_u8))
  input.write(fuzz_peer_message(rng, AgeSh::Constants::MSG_KEY_EXCHANGE, AgeSh::Messages::KEY_EXCHANGE_SIZE, valid_exchange))
  input.write(fuzz_peer_message(rng, AgeSh::Constants::MSG_HOST_CHALLENGE, AgeSh::Messages::HOST_CHALLENGE_SIZE))
  input.rewind
  expect_only_protocol_error("Handshake.server", input.to_slice) do
    AgeSh::Handshake.server(DuplexIO.new(input, IO::Memory.new), host_key)
  end
end

# `Handshake.client` fed a hostile server: hostile host key message, then a
# hostile confirmation.
private def fuzz_handshake_client(rng : Random, host_key : AgeSh::Server::HostKey::Key, ek : Bytes) : Nil
  input = IO::Memory.new
  input.write(spec_wire_frame(AgeSh::Messages.write_version))
  _, ct = AgeSh::Crypto::PQKey.encap(ek)
  valid_host = AgeSh::Messages.write_host_key(ct, host_key.public_bytes)
  input.write(fuzz_peer_message(rng, AgeSh::Constants::MSG_HOST_KEY, AgeSh::Messages::HOST_KEY_SIZE, valid_host))
  input.write(fuzz_peer_message(rng, AgeSh::Constants::MSG_HOST_CONFIRM, AgeSh::Messages::HOST_CONFIRM_SIZE))
  input.rewind
  pinned = rng.next_bool ? host_key.public_bytes : nil
  expect_only_protocol_error("Handshake.client", input.to_slice) do
    AgeSh::Handshake.client(DuplexIO.new(input, IO::Memory.new), pinned)
  end
end

# A record carrying `payload`, as the peer's transport would frame it.
private def fuzz_record(session : AgeSh::Transport::Session, payload : Bytes) : Bytes
  session.send_frame(AgeSh::Constants::TAG_DATA, payload).dup
end

# `Authentication.server` fed a hostile client over a real transport: hostile
# request, hostile response.
private def fuzz_auth_server(rng : Random, identity : AgeSh::Client::Identity) : Nil
  key = Random::Secure.random_bytes(32)
  peer = AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Client)
  request = case rng.rand(4)
            when 0 then AgeSh::Messages.write_auth_request("alice", identity.public_key)
            when 1
              # A key string at, around and far from the exact length.
              AgeSh::Messages.write_auth_request("alice", "age1pq1" + "q" * (1952 + rng.rand(9) - 4))
            when 2 then fuzz_sized(rng, AgeSh::Constants::MSG_AUTH_REQUEST, rng.rand(2400))
            else        fuzz_mutate(rng, AgeSh::Messages.write_auth_request("alice", identity.public_key))
            end
  input = IO::Memory.new
  input.write(fuzz_record(peer, request))
  input.write(fuzz_record(peer, fuzz_sized(rng, AgeSh::Constants::MSG_AUTH_RESPONSE, AgeSh::Messages::AUTH_RESPONSE_SIZE)))
  input.rewind
  resolver = Proc(String, {String, LibC::UidT}?).new { |_| nil }
  expect_only_protocol_error("Authentication.server", input.to_slice) do
    AgeSh::Authentication.server(
      AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Server),
      DuplexIO.new(input, IO::Memory.new), Bytes.new(32, 2_u8), resolver)
  end
end

# `Authentication.client` fed a hostile server: hostile challenge (sometimes a
# real wrap, sometimes mangled), hostile result.
private def fuzz_auth_client(rng : Random, identity : AgeSh::Client::Identity, valid_challenge : Bytes) : Nil
  key = Random::Secure.random_bytes(32)
  peer = AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Server)
  challenge = if rng.rand(3) == 0
                fuzz_mutate(rng, valid_challenge)
              else
                fuzz_sized(rng, AgeSh::Constants::MSG_AUTH_CHALLENGE, AgeSh::Messages::AUTH_CHALLENGE_SIZE)
              end
  input = IO::Memory.new
  input.write(fuzz_record(peer, challenge))
  input.write(fuzz_record(peer, fuzz_sized(rng, AgeSh::Constants::MSG_AUTH_RESULT, AgeSh::Messages::AUTH_RESULT_SUCCESS_SIZE)))
  input.rewind
  expect_only_protocol_error("Authentication.client", input.to_slice) do
    AgeSh::Authentication.client(
      AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Client),
      DuplexIO.new(input, IO::Memory.new), Bytes.new(32, 2_u8), "alice", identity)
  end
end

describe "handshake and authentication hostile input" do
  it "rejects v12 messages at, around and far from their exact sizes with AgeSh::Error only" do
    rng = Random.new(FUZZ_SEED + 6)
    shapes = fuzz_shapes
    FUZZ_ITERATIONS.times do
      type, size = shapes[rng.rand(shapes.size)]
      expect_decoders_clean(fuzz_sized(rng, type, size))
    end
  end

  it "survives truncated and extended valid v12 messages" do
    rng = Random.new(FUZZ_SEED + 7)
    messages = fuzz_valid_messages
    FUZZ_ITERATIONS.times do
      message = messages[rng.rand(messages.size)]
      cut = rng.rand(message.size + 1)
      expect_decoders_clean(message[0, cut])
      expect_decoders_clean(message + Bytes.new(1 + rng.rand(3), rng.rand(256).to_u8!))
    end
  end

  it "drives Handshake.server and Handshake.client with hostile peer messages" do
    rng = Random.new(FUZZ_SEED + 8)
    host_key = spec_host_key
    ek = AgeSh::Crypto::PQKey.expand(Random::Secure.random_bytes(32)).public_key
    (FUZZ_ITERATIONS // 5).times do
      fuzz_handshake_server(rng, host_key, ek)
      fuzz_handshake_client(rng, host_key, ek)
    end
  end

  it "drives Authentication.server and Authentication.client with hostile peer messages" do
    rng = Random.new(FUZZ_SEED + 9)
    identity = spec_identity
    enc, sealed, _, _ = AgeSh::Crypto::KemWrap.seal(Bytes.new(64, 3_u8), identity.public_bytes, AgeSh::Crypto::KemWrap::AUTH)
    valid_challenge = AgeSh::Messages.write_auth_challenge(enc, sealed)
    (FUZZ_ITERATIONS // 5).times do
      fuzz_auth_server(rng, identity)
      # Authentication.client wipes the identity's private key, so every
      # iteration drives it with a fresh one.
      fuzz_auth_client(rng, spec_identity, valid_challenge)
    end
  end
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

# A padded record's plaintext is attacker-controlled once the channel is open
# (a client with a valid key can send anything), and RecordReader is the one
# place that unwraps it. Whatever arrives must be accepted or raise
# AgeSh::Error, and an accepted payload must lie inside the record.
private def fuzz_padded_read(plaintext : Bytes) : {UInt8, Bytes}?
  key = Random::Secure.random_bytes(32)
  sender = AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Client)
  receiver = AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Server)
  io = IO::Memory.new
  AgeSh::Framer.write_frame(io, sender.send_prefaced(plaintext))
  io.rewind
  dst = Bytes.new(AgeSh::Constants::MAX_RECORD_SIZE)
  result = AgeSh::RecordReader.new(receiver, io).next(dst)
  if result
    raise "payload escaped its record: #{fuzz_hex(plaintext)}" if result[1].size > plaintext.size - 1
    raise "TAG_PADDED leaked to the caller: #{fuzz_hex(plaintext)}" if result[0] == AgeSh::Constants::TAG_PADDED
  end
  result
rescue AgeSh::Error
  nil
end

private def fuzz_padded_valid(rng : Random) : Bytes
  bucket = AgeSh::Constants::EXEC_PAD_BUCKETS[rng.rand(AgeSh::Constants::EXEC_PAD_BUCKETS.size)]
  length = rng.rand(bucket - AgeSh::Constants::PADDED_HEADER_SIZE + 1)
  plain = Bytes.new(bucket, 0_u8)
  plain[0] = AgeSh::Constants::TAG_PADDED
  IO::ByteFormat::BigEndian.encode(length.to_u16, plain[1, 2])
  plain[3] = rng.rand(4).to_u8
  length.times { |i| plain[4 + i] = rng.rand(256).to_u8! }
  plain
end

describe "padded record parser hostile input" do
  it "accepts well-formed records of every bucket" do
    rng = Random.new(FUZZ_SEED + 10)
    FUZZ_ITERATIONS.times do
      refute_nil fuzz_padded_read(fuzz_padded_valid(rng))
    end
  end

  it "survives random bytes behind the padded tag with AgeSh::Error only" do
    rng = Random.new(FUZZ_SEED + 11)
    FUZZ_ITERATIONS.times do
      plain = fuzz_bytes(rng, 5000)
      plain = Bytes.new(1, 0_u8) if plain.empty?
      plain[0] = AgeSh::Constants::TAG_PADDED
      fuzz_padded_read(plain)
    end
  end

  it "survives mutated well-formed records, wrong sizes and wrong lengths" do
    rng = Random.new(FUZZ_SEED + 12)
    FUZZ_ITERATIONS.times do
      plain = fuzz_padded_valid(rng)
      case rng.rand(4)
      when 0 # flip one byte anywhere
        plain[rng.rand(plain.size)] ^= (1 + rng.rand(255)).to_u8!
      when 1 # a size next to a bucket
        size = {plain.size - 1, plain.size + 1}[rng.rand(2)]
        plain = size < 1 ? Bytes[plain[0]] : Bytes.new(size) { |i| i < plain.size ? plain[i] : 0_u8 }
      when 2 # any length field
        IO::ByteFormat::BigEndian.encode(rng.rand(0x10000).to_u16, plain[1, 2])
      else # inner tag nested or chaff
        plain[3] = {AgeSh::Constants::TAG_PADDED, AgeSh::Constants::TAG_CHAFF}[rng.rand(2)]
      end
      fuzz_padded_read(plain)
    end
  end

  it "survives every record size from 1 to 4200 bytes" do
    (1..4200).each do |size|
      plain = Bytes.new(size, 0_u8)
      plain[0] = AgeSh::Constants::TAG_PADDED
      fuzz_padded_read(plain)
    end
  end
end

# Where the rekey handlers write: nowhere. Records are fed to them as a hostile
# peer would send them.
private class FuzzSink
  include AgeSh::Rekey::Sink

  def send_rekey(tag : UInt8, payload : Bytes, & : ->) : Bool
    yield
    true
  end
end

private def fuzz_rekey_payload(rng : Random, exact : Int32) : Bytes
  size = case rng.rand(4)
         when 0 then exact
         when 1 then exact + rng.rand(5) - 2
         when 2 then rng.rand(2 * exact + 8)
         else        0
         end
  size = 0 if size < 0
  case rng.rand(3)
  when 0 then Bytes.new(size, 0_u8)
  when 1 then Bytes.new(size, 0xFF_u8)
  else        Bytes.new(size) { rng.rand(256).to_u8! }
  end
end

# Rekey records are attacker-controlled once the channel is open. Each end must
# accept them or raise AgeSh::Error, whatever the tag, size and content.
private def fuzz_rekey_feed(rng : Random, client_side : Bool) : Nil
  key = Random::Secure.random_bytes(32)
  sender = AgeSh::Transport::Session.new(key, client_side ? AgeSh::Transport::Role::Server : AgeSh::Transport::Role::Client)
  receiver = AgeSh::Transport::Session.new(key, client_side ? AgeSh::Transport::Role::Client : AgeSh::Transport::Role::Server)
  failure = ->(_ex : Exception) { nil }
  handler = if client_side
              clock = Time.instant
              client = AgeSh::Rekey::Client.new(receiver, FuzzSink.new, failure,
                AgeSh::Rekey::Policy.new(1.millisecond, UInt64::MAX, 1.millisecond, 1.second),
                -> { clock += 1.hour; clock })
              client.request_if_due if rng.rand(4) > 0
              client
            else
              AgeSh::Rekey::Server.new(receiver, FuzzSink.new, failure, 1.millisecond)
            end

  stream = IO::Memory.new
  inner_tags = {AgeSh::Constants::TAG_REKEY_REQUEST, AgeSh::Constants::TAG_REKEY_REPLY, AgeSh::Constants::TAG_REKEY_DONE,
                AgeSh::Constants::TAG_DATA, AgeSh::Constants::TAG_CHAFF}
  (1 + rng.rand(4)).times do
    tag = inner_tags[rng.rand(inner_tags.size)]
    exact = case tag
            when AgeSh::Constants::TAG_REKEY_REQUEST then AgeSh::Crypto::PQKey::PUBLIC_KEY_SIZE
            when AgeSh::Constants::TAG_REKEY_REPLY   then AgeSh::Crypto::PQKey::CIPHERTEXT_SIZE
            else                                          8
            end
    payload = fuzz_rekey_payload(rng, exact)
    frame = if rng.rand(8) == 0
              sender.send_frame(tag, payload) # a rekey record that is not padded
            elsif tag == AgeSh::Constants::TAG_CHAFF
              sender.send_padded(tag, Bytes.empty)
            else
              sender.send_padded(tag, payload)
            end
    AgeSh::Framer.write_frame(stream, frame)
  end
  stream.rewind

  reader = AgeSh::RecordReader.new(receiver, stream, handler)
  dst = Bytes.new(AgeSh::Constants::MAX_RECORD_SIZE)
  expect_only_protocol_error("rekey handler", stream.to_slice) do
    while reader.next(dst)
    end
  end
end

describe "rekey record hostile input" do
  it "is accepted or rejected with AgeSh::Error only by the server's end" do
    rng = Random.new(FUZZ_SEED + 20)
    FUZZ_ITERATIONS.times { fuzz_rekey_feed(rng, false) }
  end

  it "is accepted or rejected with AgeSh::Error only by the client's end" do
    rng = Random.new(FUZZ_SEED + 21)
    FUZZ_ITERATIONS.times { fuzz_rekey_feed(rng, true) }
  end

  it "reaches the record reader as AgeSh::Error when no handler is set" do
    rng = Random.new(FUZZ_SEED + 22)
    FUZZ_ITERATIONS.times do
      plain = fuzz_padded_valid(rng)
      plain[3] = {AgeSh::Constants::TAG_REKEY_REQUEST, AgeSh::Constants::TAG_REKEY_REPLY, AgeSh::Constants::TAG_REKEY_DONE}[rng.rand(3)]
      fuzz_padded_read(plain)
    end
  end
end
