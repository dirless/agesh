require "file_utils"
require "socket"
require "../support/minitest_helper"

# A host key in memory, so a spec never reads or writes ~/.age/host_key.
private def connection_host_key : AgeSh::Server::HostKey::Key
  spec_host_key
end

# A scratch known_hosts path, removed even when an assertion fails.
private def with_connection_known_hosts(&block : String ->) : Nil
  dir = File.tempname("agesh-connect-spec")
  # 0700 so the known_hosts directory check does not depend on the umask.
  Dir.mkdir_p(dir, mode: 0o700)
  begin
    block.call(File.join(dir, "known_hosts"))
  ensure
    FileUtils.rm_rf(dir)
  end
end

# One connection: a real `Handshake.server` on one end of a socket pair and
# `Connect.establish` on the other. The channel carries the server's result or
# the exception it raised, so a server side that fails fails the test instead of
# vanishing into a fiber. Both sockets are closed on the way out, which also
# releases a side that is blocked in a read.
private def with_connection(
  host_key : AgeSh::Server::HostKey::Key,
  &block : (DuplexIO, Channel(AgeSh::Handshake::ServerResult | Exception) ->)
) : Nil
  left, right = UNIXSocket.pair
  results = Channel(AgeSh::Handshake::ServerResult | Exception).new(1)
  begin
    spawn do
      results.send(AgeSh::Handshake.server(DuplexIO.new(right, right), host_key))
    rescue ex
      results.send(ex)
    end
    block.call(DuplexIO.new(left, left), results)
  ensure
    left.close rescue nil
    right.close rescue nil
  end
end

# The server side's result, re-raising whatever it raised.
private def connection_server_result(
  results : Channel(AgeSh::Handshake::ServerResult | Exception),
) : AgeSh::Handshake::ServerResult
  case outcome = results.receive
  when Exception
    raise outcome
  else
    outcome
  end
end

describe AgeSh::Client::Connect do
  describe ".establish" do
    it "pins the host key on first contact and says so on the log" do
      host_key = connection_host_key

      with_connection_known_hosts do |path|
        known_hosts = AgeSh::Client::KnownHosts.new(path)
        log = IO::Memory.new

        with_connection(host_key) do |io, results|
          transport, transcript = AgeSh::Client::Connect.establish(io, "example.com", 2202, known_hosts, log)
          server = connection_server_result(results)

          assert_equal AgeSh::Handshake.host_key_string(host_key.public_bytes),
            known_hosts.lookup("example.com", 2202)

          assert_equal 32, transcript.size
          assert_equal server.transcript, transcript

          # Both ends derived the session keys from this handshake: what the
          # client seals, the server's own transport opens.
          frame = transport.send_frame(AgeSh::Constants::TAG_DATA, "ping".to_slice)
          record = frame[AgeSh::Framer::FRAME_HEADER_SIZE, frame.size - AgeSh::Framer::FRAME_HEADER_SIZE]
          tag, payload = server.transport.recv_record(record)
          assert_equal AgeSh::Constants::TAG_DATA, tag
          assert_equal "ping", String.new(payload)
        end

        assert_includes log.to_s, "Warning: permanently added the host key for example.com:2202"
        assert_includes log.to_s, path
        assert_includes log.to_s, host_key.fingerprint
        refute_includes log.to_s, host_key.public_key
      end
    end

    it "refuses an unknown host in strict mode, shows the fingerprint and pins nothing" do
      host_key = connection_host_key

      with_connection_known_hosts do |path|
        known_hosts = AgeSh::Client::KnownHosts.new(path)
        with_connection(host_key) do |io, _results|
          error = assert_raises(AgeSh::Error) do
            AgeSh::Client::Connect.establish(io, "example.com", 2202, known_hosts, IO::Memory.new, strict: true)
          end
          message = error.message.to_s
          assert_includes message, host_key.fingerprint
          refute_includes message, host_key.public_key
          assert_includes message, "example.com:2202"
          assert_includes message, "fingerprint the server printed at startup"
          refute_includes message, "age1pq"
        end
        assert_nil known_hosts.lookup("example.com", 2202)
      end
    end

    it "accepts a pinned host in strict mode" do
      host_key = connection_host_key

      with_connection_known_hosts do |path|
        known_hosts = AgeSh::Client::KnownHosts.new(path)
        known_hosts.record("example.com", 2202, AgeSh::Handshake.host_key_string(host_key.public_bytes))
        with_connection(host_key) do |io, results|
          AgeSh::Client::Connect.establish(io, "example.com", 2202, known_hosts, IO::Memory.new, strict: true)
          connection_server_result(results)
        end
      end
    end

    # A host whose label would not round-trip through the pin parser — control
    # characters included — would poison every later lookup or bind no pin at
    # all, so first contact refuses the pin cleanly: nothing is written to the
    # pin file, and nothing carrying the control characters is logged.
    it "refuses first contact with a host whose label would not round-trip" do
      host_key = connection_host_key

      with_connection_known_hosts do |path|
        known_hosts = AgeSh::Client::KnownHosts.new(path)
        log = IO::Memory.new

        with_connection(host_key) do |io, results|
          error = assert_raises(AgeSh::Client::KnownHosts::Error) do
            AgeSh::Client::Connect.establish(io, "evil\e[2J.example", 2202, known_hosts, log)
          end
          assert_includes error.message.to_s, "cannot be recorded"
          connection_server_result(results)
        end

        refute File.exists?(path)
        assert_equal "", log.to_s
      end
    end

    it "accepts a matching pin on a later connection and logs nothing" do
      host_key = connection_host_key

      with_connection_known_hosts do |path|
        known_hosts = AgeSh::Client::KnownHosts.new(path)

        # First contact is what records the pin.
        with_connection(host_key) do |io, results|
          AgeSh::Client::Connect.establish(io, "example.com", 2202, known_hosts, IO::Memory.new)
          connection_server_result(results)
        end
        pinned = File.read(path)

        log = IO::Memory.new
        with_connection(host_key) do |io, results|
          _transport, transcript = AgeSh::Client::Connect.establish(io, "example.com", 2202, known_hosts, log)
          server = connection_server_result(results)

          assert_equal 32, transcript.size
          assert_equal server.transcript, transcript
        end

        assert_equal "", log.to_s
        # A known host is not appended again.
        assert_equal pinned, File.read(path)
        assert_equal 1, File.read_lines(path).size
      end
    end

    it "refuses a server whose host key changed, before anything is sent" do
      host_key = connection_host_key
      impostor_key = connection_host_key

      with_connection_known_hosts do |path|
        known_hosts = AgeSh::Client::KnownHosts.new(path)
        impostor = AgeSh::Handshake.host_key_string(impostor_key.public_bytes)
        known_hosts.record("example.com", 2202, impostor)

        with_connection(host_key) do |io, _results|
          error = assert_raises(AgeSh::Error) do
            AgeSh::Client::Connect.establish(io, "example.com", 2202, known_hosts, IO::Memory.new)
          end
          message = error.message.to_s
          assert_includes message, "Host key mismatch"
          assert_includes message, impostor_key.fingerprint
          assert_includes message, host_key.fingerprint
          refute_includes message, host_key.public_key
          refute_includes message, impostor
        end

        # The pin survives a refused connection: an impostor must not be able to
        # replace it by presenting a different key.
        assert_equal impostor, known_hosts.lookup("example.com", 2202)
      end
    end

    it "refuses a known_hosts entry that is not an AGE key instead of trusting on first contact" do
      host_key = connection_host_key

      with_connection_known_hosts do |path|
        File.write(path, "example.com:2202 not-an-age-key\n")
        File.chmod(path, 0o600)
        known_hosts = AgeSh::Client::KnownHosts.new(path)

        with_connection(host_key) do |io, _results|
          error = assert_raises(AgeSh::Error) do
            AgeSh::Client::Connect.establish(io, "example.com", 2202, known_hosts, IO::Memory.new)
          end
          assert_includes error.message.to_s, "example.com:2202"
          assert_includes error.message.to_s, "not a post-quantum host key"
        end

        # Falling back to first contact would silently drop the pin.
        assert_equal "example.com:2202 not-an-age-key\n", File.read(path)
      end
    end

    it "refuses a malformed known_hosts line instead of trusting on first contact" do
      host_key = connection_host_key

      with_connection_known_hosts do |path|
        File.write(path, "example.com:2202 age1pinned build box\n")
        File.chmod(path, 0o600)
        known_hosts = AgeSh::Client::KnownHosts.new(path)

        with_connection(host_key) do |io, _results|
          error = assert_raises(AgeSh::Error) do
            AgeSh::Client::Connect.establish(io, "example.com", 2202, known_hosts, IO::Memory.new)
          end
          assert_includes error.message.to_s, "malformed entry"
        end

        assert_equal "example.com:2202 age1pinned build box\n", File.read(path)
      end
    end

    it "refuses a classical known_hosts entry and tells the user to remove it" do
      host_key = connection_host_key

      with_connection_known_hosts do |path|
        _, classical = Age::X25519.generate_keypair
        entry = Age::Bech32.encode("age", classical)
        File.write(path, "example.com:2202 #{entry}\n")
        File.chmod(path, 0o600)
        known_hosts = AgeSh::Client::KnownHosts.new(path)

        with_connection(host_key) do |io, _results|
          error = assert_raises(AgeSh::Error) do
            AgeSh::Client::Connect.establish(io, "example.com", 2202, known_hosts, IO::Memory.new)
          end
          message = error.message.to_s
          assert_includes message, "example.com:2202"
          assert_includes message, "post-quantum"
          assert_includes message, "remove that stale line"
          assert_includes message, path
        end

        # The pin file is left alone: nothing was pinned over the stale line.
        assert_includes File.read(path), entry
      end
    end

    it "refuses a post-quantum known_hosts entry of the wrong length" do
      host_key = connection_host_key

      with_connection_known_hosts do |path|
        entry = Age::Bech32.encode(AgeSh::Crypto::PQKey::PUBLIC_HRP, Bytes.new(AgeSh::Crypto::PQKey::PUBLIC_KEY_SIZE - 16))
        File.write(path, "example.com:2202 #{entry}\n")
        File.chmod(path, 0o600)
        known_hosts = AgeSh::Client::KnownHosts.new(path)

        with_connection(host_key) do |io, _results|
          error = assert_raises(AgeSh::Error) do
            AgeSh::Client::Connect.establish(io, "example.com", 2202, known_hosts, IO::Memory.new)
          end
          assert_includes error.message.to_s, "not a post-quantum host key"
        end
      end
    end

    it "refuses pins of the wrong HRP, one byte off the exact size or oversized" do
      host_key = connection_host_key
      pq = AgeSh::Crypto::PQKey::PUBLIC_HRP
      pins = [
        Age::Bech32.encode("agex", Bytes.new(1216, 1_u8)),
        Age::Bech32.encode(pq, Bytes.new(1215, 1_u8)),
        Age::Bech32.encode(pq, Bytes.new(1217, 1_u8)),
        "age1pq1" + "q" * 3000,
      ]

      pins.each do |pin|
        with_connection_known_hosts do |path|
          File.write(path, "example.com:2202 #{pin}\n")
          File.chmod(path, 0o600)
          known_hosts = AgeSh::Client::KnownHosts.new(path)

          with_connection(host_key) do |io, _results|
            error = assert_raises(AgeSh::Error) do
              AgeSh::Client::Connect.establish(io, "example.com", 2202, known_hosts, IO::Memory.new)
            end
            assert_includes error.message.to_s, "not a post-quantum host key"
          end
          assert_equal "example.com:2202 #{pin}\n", File.read(path)
        end
      end
    end

    it "stores and finds the full 1959 character key" do
      host_key = connection_host_key

      with_connection_known_hosts do |path|
        known_hosts = AgeSh::Client::KnownHosts.new(path)
        assert_equal 1959, host_key.public_key.size

        with_connection(host_key) do |io, results|
          AgeSh::Client::Connect.establish(io, "example.com", 2202, known_hosts, IO::Memory.new)
          connection_server_result(results)
        end

        assert_equal host_key.public_key, known_hosts.lookup("example.com", 2202)
        with_connection(host_key) do |io, results|
          AgeSh::Client::Connect.establish(io, "example.com", 2202, known_hosts, IO::Memory.new, strict: true)
          connection_server_result(results)
        end
      end
    end

    it "refuses to use a pin file another local user could rewrite" do
      host_key = connection_host_key

      with_connection_known_hosts do |path|
        known_hosts = AgeSh::Client::KnownHosts.new(path)
        known_hosts.record("example.com", 2202, AgeSh::Handshake.host_key_string(host_key.public_bytes))
        File.chmod(File.dirname(path), 0o777)

        with_connection(host_key) do |io, _results|
          error = assert_raises(AgeSh::Error) do
            AgeSh::Client::Connect.establish(io, "example.com", 2202, known_hosts, IO::Memory.new)
          end
          assert_includes error.message.to_s, "writable"
        end
      end
    end

    it "pins a host key per port, so another port is a first contact again" do
      host_key = connection_host_key

      with_connection_known_hosts do |path|
        known_hosts = AgeSh::Client::KnownHosts.new(path)
        known_hosts.record("example.com", 2202, AgeSh::Handshake.host_key_string(connection_host_key.public_bytes))

        log = IO::Memory.new
        with_connection(host_key) do |io, results|
          AgeSh::Client::Connect.establish(io, "example.com", 2299, known_hosts, log)
          connection_server_result(results)
        end

        assert_includes log.to_s, "example.com:2299"
        assert_equal AgeSh::Handshake.host_key_string(host_key.public_bytes), known_hosts.lookup("example.com", 2299)
      end
    end
  end
end
