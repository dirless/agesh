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

private def ratchet_interval : Int32
  AgeSh::Constants::RATCHET_INTERVAL
end

describe "Transport key ratchet" do
  it "keeps both ends in step over thousands of records, mixing both overloads" do
    key = Random::Secure.random_bytes(32)
    sender = AgeSh::Transport::Direction.new(key.dup)
    receiver = AgeSh::Transport::Direction.new(key.dup)
    seal = Bytes.new(300 + AgeSh::Transport::TAG_SIZE)
    open = Bytes.new(300)

    3000.times do |i|
      plain = Bytes.new(1 + i % 300) { |j| (i + j).to_u8! }
      if i.even?
        assert_equal plain, receiver.decrypt(sender.encrypt(plain))
      else
        sealed = sender.encrypt(plain, seal)
        assert_equal plain, receiver.decrypt(sealed.dup, open)
      end
    end
  end

  it "replaces the key after the interval and only then" do
    key = Random::Secure.random_bytes(32)
    original = key.dup
    sender = AgeSh::Transport::Direction.new(key)

    (ratchet_interval - 1).times { sender.encrypt("x".to_slice) }
    assert_equal original, key

    sender.encrypt("x".to_slice)
    refute_equal original, key
    expected = Age::HKDF.sha256(original, Bytes.new(0), AgeSh::Constants::RATCHET_INFO.to_slice, 32)
    assert_equal expected, key
  end

  it "does not open an earlier record with a key captured after a ratchet" do
    key = Random::Secure.random_bytes(32)
    sender = AgeSh::Transport::Direction.new(key)
    first = sender.encrypt("before the ratchet".to_slice)
    (ratchet_interval - 1).times { sender.encrypt("filler".to_slice) }
    captured = key.dup

    # The captured key is the current one: it opens what comes next...
    later = sender.encrypt("after".to_slice)
    assert_equal "after".to_slice, AgeSh::Transport::Direction.new(captured, ratchet_interval.to_u32).decrypt(later)
    # ...but not record 0, under any counter, and the old key no longer opens
    # the current stream either.
    [0_u32, ratchet_interval.to_u32].each do |counter|
      assert_raises(AgeSh::Error) { AgeSh::Transport::Direction.new(captured.dup, counter).decrypt(first) }
    end
    assert_raises(AgeSh::Error) do
      AgeSh::Transport::Direction.new(Random::Secure.random_bytes(32), ratchet_interval.to_u32).decrypt(later)
    end
  end

  it "keeps counting through a ratchet and still stops at the end of the counter" do
    start = UInt32::MAX - (2 * ratchet_interval).to_u32
    key = Random::Secure.random_bytes(32)
    sender = AgeSh::Transport::Direction.new(key.dup, start)
    receiver = AgeSh::Transport::Direction.new(key.dup, start)

    (2 * ratchet_interval).times do |i|
      plain = "record #{i}".to_slice
      assert_equal plain, receiver.decrypt(sender.encrypt(plain))
    end
    assert_raises_message(AgeSh::Error, "Transport counter exhausted") { sender.encrypt("x".to_slice) }
    assert_raises_message(AgeSh::Error, "Transport counter exhausted") { receiver.decrypt(Bytes.new(32)) }
  end

  it "wipes the confirmation key by the first ratchet" do
    direction = AgeSh::Transport::Direction.new(Random::Secure.random_bytes(32))
    direction.mac("confirm".to_slice)

    ratchet_interval.times { direction.encrypt("x".to_slice) }

    assert_raises_message(AgeSh::Error, /Confirmation key/) { direction.mac("confirm".to_slice) }
    # The record key itself goes on working.
    direction.encrypt("x".to_slice)
  end

  it "ratchets on demand, keeping the counter and wiping the confirmation key" do
    key = Random::Secure.random_bytes(32)
    original = key.dup
    direction = AgeSh::Transport::Direction.new(key, 7_u32)
    direction.mac("confirm".to_slice)

    direction.ratchet

    expected = Age::HKDF.sha256(original, Bytes.new(0), AgeSh::Constants::RATCHET_INFO.to_slice, 32)
    refute_equal original, key
    assert_equal expected, key
    assert_raises_message(AgeSh::Error, /Confirmation key/) { direction.mac("confirm".to_slice) }
    # The next record seals under the new key with the counter it had, not a
    # reset one: the nonce is [8 zero bytes][4-byte BE counter].
    nonce = Bytes.new(AgeSh::Transport::NONCE_SIZE)
    IO::ByteFormat::BigEndian.encode(7_u32, nonce[8, 4])
    assert_equal Age::ChaCha20Poly1305.encrypt(expected, nonce, "payload".to_slice),
      direction.encrypt("payload".to_slice)
  end

  it "restarts the batch after an on-demand ratchet" do
    key = Random::Secure.random_bytes(32)
    direction = AgeSh::Transport::Direction.new(key)
    direction.ratchet
    after = key.dup

    (ratchet_interval - 1).times { direction.encrypt("x".to_slice) }
    assert_equal after, key
    direction.encrypt("x".to_slice)
    expected = Age::HKDF.sha256(after, Bytes.new(0), AgeSh::Constants::RATCHET_INFO.to_slice, 32)
    assert_equal expected, key
  end

  it "refuses to ratchet a wiped direction" do
    direction = AgeSh::Transport::Direction.new(Random::Secure.random_bytes(32))
    direction.wipe
    assert_raises_message(AgeSh::Error, "Transport keys have been wiped") { direction.ratchet }
  end

  it "ends the direction when a record does not open" do
    key = Random::Secure.random_bytes(32)
    sender = AgeSh::Transport::Direction.new(key.dup)
    receiver = AgeSh::Transport::Direction.new(key.dup)
    bad = sender.encrypt("one".to_slice).dup
    bad[0] ^= 1_u8
    good = sender.encrypt("two".to_slice)

    assert_raises(AgeSh::Error) { receiver.decrypt(bad) }
    assert_raises_message(AgeSh::Error, /wiped/) { receiver.decrypt(good) }
    assert_raises_message(AgeSh::Error, /wiped/) { receiver.decrypt(good, Bytes.new(good.size)) }
  end

  it "ends the direction when a record is too short to hold a tag" do
    receiver = AgeSh::Transport::Direction.new(Random::Secure.random_bytes(32))

    assert_raises(AgeSh::Error) { receiver.decrypt(Bytes.new(3)) }
    assert_raises_message(AgeSh::Error, /wiped/) { receiver.decrypt(Bytes.new(40)) }
  end

  it "ratchets sessions end to end across both directions" do
    key = Random::Secure.random_bytes(32)
    client = AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Client)
    server = AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Server)

    500.times do |i|
      frame = client.send_frame(AgeSh::Constants::TAG_DATA, "up #{i}".to_slice)
      _, payload = server.recv_record(unframe(frame).dup)
      assert_equal "up #{i}", String.new(payload)
      frame = server.send_padded(AgeSh::Constants::TAG_DATA, "down #{i}".to_slice)
      tag, _ = client.recv_record(unframe(frame).dup)
      assert_equal AgeSh::Constants::TAG_PADDED, tag
    end
  end
end

describe "Transport rekey" do
  # Both ends send `before` records, switch together at the next record and send
  # `after` more. A switch is a rekey of the sender's direction after the write
  # and of the receiver's after the open, as the protocol does it.
  def rekey_round(before : Int32, after : Int32) : Nil
    key = Random::Secure.random_bytes(32)
    sender = AgeSh::Transport::Direction.new(key.dup)
    receiver = AgeSh::Transport::Direction.new(key.dup)
    secret = Random::Secure.random_bytes(32)
    binding = Random::Secure.random_bytes(32)

    before.times do |i|
      assert_equal "a#{i}", String.new(receiver.decrypt(sender.encrypt("a#{i}".to_slice)))
    end
    # The record before the switch is the last under the old key.
    assert_equal "last", String.new(receiver.decrypt(sender.encrypt("last".to_slice)))
    sender.rekey(secret, binding)
    receiver.rekey(secret, binding)
    after.times do |i|
      assert_equal "b#{i}", String.new(receiver.decrypt(sender.encrypt("b#{i}".to_slice)))
    end
  end

  it "keeps both ends in step wherever the switch falls, ratchet boundaries included" do
    # Every position in two ratchet batches, so the switch lands before, on and
    # after each boundary, and at least two batches follow it.
    (0..(2 * ratchet_interval + 1)).each do |before|
      rekey_round(before, 2 * ratchet_interval + 3)
    end
  end

  it "mixes after the ratchet step of the switching record" do
    # The 32nd record is the one that ratchets; the rekey follows it on both ends.
    key = Random::Secure.random_bytes(32)
    sender = AgeSh::Transport::Direction.new(key.dup)
    receiver = AgeSh::Transport::Direction.new(key.dup)
    (ratchet_interval - 1).times { receiver.decrypt(sender.encrypt("x".to_slice)) }
    boundary = sender.encrypt("boundary".to_slice)
    assert_equal "boundary", String.new(receiver.decrypt(boundary))

    secret = Random::Secure.random_bytes(32)
    binding = Random::Secure.random_bytes(32)
    sender.rekey(secret, binding)
    receiver.rekey(secret, binding)
    assert_equal "next", String.new(receiver.decrypt(sender.encrypt("next".to_slice)))
  end

  it "does not reset the nonce counter and wipes the confirmation key" do
    key = Random::Secure.random_bytes(32)
    sender = AgeSh::Transport::Direction.new(key.dup, UInt32::MAX - 3)
    receiver = AgeSh::Transport::Direction.new(key.dup, UInt32::MAX - 3)
    sender.mac("confirm".to_slice)

    receiver.decrypt(sender.encrypt("one".to_slice))
    secret = Random::Secure.random_bytes(32)
    binding = Random::Secure.random_bytes(32)
    sender.rekey(secret, binding)
    receiver.rekey(secret, binding)

    assert_raises_message(AgeSh::Error, /Confirmation key/) { sender.mac("confirm".to_slice) }
    receiver.decrypt(sender.encrypt("two".to_slice))
    # The counter kept counting through the rekey, so it runs out here.
    assert_raises_message(AgeSh::Error, /counter exhausted/) do
      4.times { sender.encrypt("x".to_slice) }
    end
  end

  it "gives a key that depends on the secret, the binding and the old key" do
    key = Random::Secure.random_bytes(32)
    secret = Random::Secure.random_bytes(32)
    binding = Random::Secure.random_bytes(32)

    make = ->(k : Bytes, s : Bytes, b : Bytes) do
      direction = AgeSh::Transport::Direction.new(k.dup)
      direction.rekey(s, b)
      direction.encrypt("probe".to_slice).dup
    end
    reference = make.call(key, secret, binding)

    assert_equal reference, make.call(key, secret, binding)
    refute_equal reference, make.call(key, Random::Secure.random_bytes(32), binding)
    refute_equal reference, make.call(key, secret, Random::Secure.random_bytes(32))
    refute_equal reference, make.call(Random::Secure.random_bytes(32), secret, binding)
  end

  it "cannot be followed from the old keys and the wire" do
    key = Random::Secure.random_bytes(32)
    sender = AgeSh::Transport::Direction.new(key.dup)
    receiver = AgeSh::Transport::Direction.new(key.dup)
    # Somebody who copied the direction's state before the rekey and sees the
    # whole wire, but not the exchange's secret.
    attacker = AgeSh::Transport::Direction.new(key.dup)

    frames = [] of Bytes
    10.times { frames << sender.encrypt("before".to_slice).dup }
    frames.each do |frame|
      receiver.decrypt(frame)
      attacker.decrypt(frame)
    end

    secret = Random::Secure.random_bytes(32)
    binding = Random::Secure.random_bytes(32)
    sender.rekey(secret, binding)
    receiver.rekey(secret, binding)

    later = sender.encrypt("after".to_slice).dup
    assert_equal "after", String.new(receiver.decrypt(later))
    assert_raises(AgeSh::Error) { attacker.decrypt(later) }
  end

  it "counts the bytes it seals and opens" do
    key = Random::Secure.random_bytes(32)
    sender = AgeSh::Transport::Direction.new(key.dup)
    receiver = AgeSh::Transport::Direction.new(key.dup)
    sealed = sender.encrypt(Bytes.new(100))
    receiver.decrypt(sealed)

    assert_equal 116_u64, sender.bytes
    assert_equal 116_u64, receiver.bytes
  end

  it "refuses to rekey a wiped direction" do
    direction = AgeSh::Transport::Direction.new(Random::Secure.random_bytes(32))
    direction.wipe
    assert_raises(AgeSh::Error) { direction.rekey(Bytes.new(32), Bytes.new(32)) }
  end
end
