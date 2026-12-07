require "../support/minitest_helper"

# Drops the length prefix a sent frame starts with, leaving the record itself.
def unframe(frame : Bytes) : Bytes
  frame[AgeSh::Framer::FRAME_HEADER_SIZE, frame.size - AgeSh::Framer::FRAME_HEADER_SIZE]
end

describe AgeSh::Transport do
  describe "Direction" do
    it "encrypts and decrypts a single record" do
      key = Random::Secure.random_bytes(32)
      sender = AgeSh::Transport::Direction.new(key)
      receiver = AgeSh::Transport::Direction.new(key)
      plaintext = "hello world".to_slice

      ciphertext = sender.encrypt(plaintext)
      refute_equal plaintext, ciphertext
      assert_equal plaintext.size + 16, ciphertext.size # +16 for Poly1305 tag

      recovered = receiver.decrypt(ciphertext)
      assert_equal plaintext, recovered
    end

    it "encrypts multiple records with different ciphertexts" do
      key = Random::Secure.random_bytes(32)
      sender = AgeSh::Transport::Direction.new(key)
      plaintext = "same data".to_slice

      ct1 = sender.encrypt(plaintext)
      ct2 = sender.encrypt(plaintext)
      refute_equal ct1, ct2 # different nonce counters

      # Decrypt both — order matters
      receiver = AgeSh::Transport::Direction.new(key)
      assert_equal plaintext, receiver.decrypt(ct1)
      assert_equal plaintext, receiver.decrypt(ct2)
    end

    it "fails on wrong counter order (replay detection)" do
      key = Random::Secure.random_bytes(32)
      sender = AgeSh::Transport::Direction.new(key)
      _ct1 = sender.encrypt("first".to_slice)
      ct2 = sender.encrypt("second".to_slice)

      receiver = AgeSh::Transport::Direction.new(key)
      # Trying to decrypt ct2 first when it was the second record encrypted
      assert_raises(AgeSh::Error) do
        receiver.decrypt(ct2)
      end
    end

    it "round-trips empty payload" do
      key = Random::Secure.random_bytes(32)
      sender = AgeSh::Transport::Direction.new(key)
      receiver = AgeSh::Transport::Direction.new(key)
      ct = sender.encrypt(Bytes.new(0))
      assert_equal Bytes.new(0), receiver.decrypt(ct)
    end
  end

  describe "Session" do
    it "round-trips tagged records bidirectionally" do
      transport_key = Random::Secure.random_bytes(32)
      client = AgeSh::Transport::Session.new(transport_key, AgeSh::Transport::Role::Client)
      server = AgeSh::Transport::Session.new(transport_key, AgeSh::Transport::Role::Server)

      # Client -> Server
      client_record = client.send_frame(AgeSh::Constants::TAG_DATA, "hello server".to_slice)
      tag, payload = server.recv_record(unframe(client_record))
      assert_equal AgeSh::Constants::TAG_DATA, tag
      assert_equal "hello server", String.new(payload)

      # Server -> Client
      server_record = server.send_frame(AgeSh::Constants::TAG_DATA, "hello client".to_slice)
      tag, payload = client.recv_record(unframe(server_record))
      assert_equal AgeSh::Constants::TAG_DATA, tag
      assert_equal "hello client", String.new(payload)
    end

    it "fails if records are swapped between directions" do
      transport_key = Random::Secure.random_bytes(32)
      client = AgeSh::Transport::Session.new(transport_key, AgeSh::Transport::Role::Client)
      _server = AgeSh::Transport::Session.new(transport_key, AgeSh::Transport::Role::Server)

      # Client encrypts for server
      record = unframe(client.send_frame(AgeSh::Constants::TAG_DATA, "test".to_slice))

      # Client tries to decrypt its own record — should fail because
      # client.recv has different key than server.recv
      assert_raises(AgeSh::Error) do
        client.recv_record(record)
      end
    end

    it "handles multiple records in sequence" do
      transport_key = Random::Secure.random_bytes(32)
      sender = AgeSh::Transport::Session.new(transport_key, AgeSh::Transport::Role::Client)
      receiver = AgeSh::Transport::Session.new(transport_key, AgeSh::Transport::Role::Server)

      100.times do |index|
        msg = "message #{index}".to_slice
        record = unframe(sender.send_frame(AgeSh::Constants::TAG_DATA, msg))
        tag, payload = receiver.recv_record(record)
        assert_equal AgeSh::Constants::TAG_DATA, tag
        assert_equal msg, payload
      end
    end
  end
end
