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
