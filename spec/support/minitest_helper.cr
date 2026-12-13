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
