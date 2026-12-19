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

    it "MACs under a key of its own, not the record key" do
      key = Random::Secure.random_bytes(32)
      data = "confirm".to_slice
      mac = AgeSh::Transport::Direction.new(key).mac(data)

      assert_equal mac, AgeSh::Transport::Direction.new(key).mac(data)
      refute_equal Age::HMAC.digest(key, data), mac
      refute_equal mac, AgeSh::Transport::Direction.new(Random::Secure.random_bytes(32)).mac(data)
    end

    it "round-trips empty payload" do
      key = Random::Secure.random_bytes(32)
      sender = AgeSh::Transport::Direction.new(key)
      receiver = AgeSh::Transport::Direction.new(key)
      ct = sender.encrypt(Bytes.new(0))
      assert_equal Bytes.new(0), receiver.decrypt(ct)
    end

    it "refuses to encrypt or decrypt once the counter is exhausted" do
      key = Random::Secure.random_bytes(32)
      direction = AgeSh::Transport::Direction.new(key, UInt32::MAX)

      assert_raises_message(AgeSh::Error, "Transport counter exhausted") do
        direction.encrypt("one too many".to_slice)
      end
      assert_raises_message(AgeSh::Error, "Transport counter exhausted") do
        direction.decrypt(Random::Secure.random_bytes(AgeSh::Transport::TAG_SIZE + 1))
      end
    end

    it "uses the counter it starts at and stops at the last nonce" do
      key = Random::Secure.random_bytes(32)
      sender = AgeSh::Transport::Direction.new(key, UInt32::MAX - 1)
      receiver = AgeSh::Transport::Direction.new(key, UInt32::MAX - 1)

      record = sender.encrypt("the last nonce".to_slice)
      assert_equal "the last nonce".to_slice, receiver.decrypt(record)

      assert_raises_message(AgeSh::Error, "Transport counter exhausted") do
        sender.encrypt("one too many".to_slice)
      end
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

    it "rejects a payload larger than the maximum and names the limit" do
      transport_key = Random::Secure.random_bytes(32)
      sender = AgeSh::Transport::Session.new(transport_key, AgeSh::Transport::Role::Client)
      limit = AgeSh::Constants::MAX_PAYLOAD_SIZE
      payload = Bytes.new(limit + 1)

      error = assert_raises_message(AgeSh::Error, /Payload too large: #{limit + 1} > #{limit}/) do
        sender.send_frame(AgeSh::Constants::TAG_DATA, payload)
      end
      assert_includes error.message.to_s, limit.to_s
    end

    it "seals a record whose plaintext is already prefaced with its tag" do
      transport_key = Random::Secure.random_bytes(32)
      sender = AgeSh::Transport::Session.new(transport_key, AgeSh::Transport::Role::Client)
      receiver = AgeSh::Transport::Session.new(transport_key, AgeSh::Transport::Role::Server)

      framed = Bytes.new(1 + 5)
      framed[0] = AgeSh::Constants::TAG_DATA
      "hello".to_slice.copy_to(framed[1, 5])

      tag, payload = receiver.recv_record(unframe(sender.send_prefaced(framed)))
      assert_equal AgeSh::Constants::TAG_DATA, tag
      assert_equal "hello", String.new(payload)
    end

    it "produces the same wire records as send_frame for the same input" do
      transport_key = Random::Secure.random_bytes(32)
      by_frame = AgeSh::Transport::Session.new(transport_key, AgeSh::Transport::Role::Client)
      by_prefaced = AgeSh::Transport::Session.new(transport_key, AgeSh::Transport::Role::Client)

      payload = "same bytes".to_slice
      framed = Bytes.new(1 + payload.size)
      framed[0] = AgeSh::Constants::TAG_WINDOW_RESIZE
      payload.copy_to(framed[1, payload.size])

      assert_equal by_frame.send_frame(AgeSh::Constants::TAG_WINDOW_RESIZE, payload),
        by_prefaced.send_prefaced(framed)
    end

    it "rejects a prefaced record that is empty or too large" do
      transport_key = Random::Secure.random_bytes(32)
      sender = AgeSh::Transport::Session.new(transport_key, AgeSh::Transport::Role::Client)
      limit = AgeSh::Constants::MAX_PAYLOAD_SIZE

      assert_raises(AgeSh::Error) { sender.send_prefaced(Bytes.new(0)) }
      assert_raises_message(AgeSh::Error, /Payload too large/) do
        sender.send_prefaced(Bytes.new(2 + limit))
      end
      # Exactly the limit, tag included, is fine.
      assert sender.send_prefaced(Bytes.new(1 + limit)).size > 0
    end

    it "accepts a payload of exactly the maximum" do
      transport_key = Random::Secure.random_bytes(32)
      sender = AgeSh::Transport::Session.new(transport_key, AgeSh::Transport::Role::Client)
      receiver = AgeSh::Transport::Session.new(transport_key, AgeSh::Transport::Role::Server)
      payload = Random::Secure.random_bytes(AgeSh::Constants::MAX_PAYLOAD_SIZE)

      frame = sender.send_frame(AgeSh::Constants::TAG_DATA, payload)
      assert_equal AgeSh::Constants::MAX_RECORD_SIZE, frame.size - AgeSh::Framer::FRAME_HEADER_SIZE

      tag, received = receiver.recv_record(unframe(frame))
      assert_equal AgeSh::Constants::TAG_DATA, tag
      assert_equal payload, received
    end
  end

  # An all-zero key is known to everybody, so a wiped session must not seal.
  it "refuses to seal, open or confirm once its keys are wiped" do
    session = AgeSh::Transport::Session.new(Random::Secure.random_bytes(32), AgeSh::Transport::Role::Server)
    record = unframe(session.send_frame(AgeSh::Constants::TAG_DATA, "secret".to_slice)).dup

    session.wipe
    session.wipe

    assert_raises(AgeSh::Error) { session.send_frame(AgeSh::Constants::TAG_DATA, "secret".to_slice) }
    assert_raises(AgeSh::Error) { session.recv_record(record) }
    assert_raises(AgeSh::Error) { session.send.mac("x".to_slice) }
  end
end
