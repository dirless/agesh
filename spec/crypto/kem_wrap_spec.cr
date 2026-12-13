require "../support/minitest_helper"

private alias KW = AgeSh::Crypto::KemWrap
private alias PQ = AgeSh::Crypto::PQKey

private def pq_pair
  secret, _ = PQ.generate
  seed = PQ.parse_secret(secret)
  {PQ.expand(seed), PQ.public_from_secret(seed)}
end

private PQ_CT_X25519_OFFSET = AgeSh::Crypto::PQKey::CIPHERTEXT_SIZE - 32

describe AgeSh::Crypto::KemWrap do
  it "round-trips and yields equal proof keys on both sides" do
    priv, pub = pq_pair
    payload = Random::Secure.random_bytes(80)
    [KW::HOST, KW::AUTH].each do |labels|
      enc, sealed, proof, ss = KW.seal(payload, pub, labels)
      assert_equal PQ::CIPHERTEXT_SIZE, enc.size
      assert_equal payload.size + 16, sealed.size
      plaintext, proof2, ss2 = KW.open(enc, sealed, priv, pub, labels)
      assert_equal payload, plaintext
      assert_equal proof, proof2
      assert_equal ss, ss2
      assert_equal 32, ss.size
      assert_equal 32, proof.size
    end
  end

  it "does not open across HOST and AUTH labels" do
    priv, pub = pq_pair
    enc, sealed, _, _ = KW.seal(Random::Secure.random_bytes(32), pub, KW::HOST)
    assert_raises(AgeSh::Error) { KW.open(enc, sealed, priv, pub, KW::AUTH) }
    enc, sealed, _, _ = KW.seal(Random::Secure.random_bytes(32), pub, KW::AUTH)
    assert_raises(AgeSh::Error) { KW.open(enc, sealed, priv, pub, KW::HOST) }
  end

  it "fails for a different recipient key" do
    _, pub = pq_pair
    other_priv, other_pub = pq_pair
    enc, sealed, _, _ = KW.seal(Random::Secure.random_bytes(32), pub, KW::AUTH)
    assert_raises(AgeSh::Error) { KW.open(enc, sealed, other_priv, other_pub, KW::AUTH) }
    assert_raises(AgeSh::Error) { KW.open(enc, sealed, other_priv, pub, KW::AUTH) }
  end

  it "fails with one uniform message for tampered enc or sealed" do
    priv, pub = pq_pair
    enc, sealed, _, _ = KW.seal(Random::Secure.random_bytes(32), pub, KW::AUTH)
    messages = [] of String?
    [0, 100, 1119].each do |i|
      bad = enc.dup
      bad[i] ^= 1_u8
      messages << assert_raises(AgeSh::Error) { KW.open(bad, sealed, priv, pub, KW::AUTH) }.message
    end
    # A low-order X25519 half fails inside decapsulation, not in the AEAD.
    low_order = enc.dup
    low_order[PQ_CT_X25519_OFFSET, 32].fill(0_u8)
    messages << assert_raises(AgeSh::Error) { KW.open(low_order, sealed, priv, pub, KW::AUTH) }.message
    [0, sealed.size - 1].each do |i|
      bad = sealed.dup
      bad[i] ^= 1_u8
      messages << assert_raises(AgeSh::Error) { KW.open(enc, bad, priv, pub, KW::AUTH) }.message
    end
    assert_equal 1, messages.uniq.size
  end

  it "uses fresh keys for every seal" do
    _, pub = pq_pair
    payload = Random::Secure.random_bytes(32)
    enc1, sealed1, proof1, _ = KW.seal(payload, pub, KW::AUTH)
    enc2, sealed2, proof2, _ = KW.seal(payload, pub, KW::AUTH)
    refute_equal enc1, enc2
    refute_equal sealed1, sealed2
    refute_equal proof1, proof2
  end

  it "derives different proof keys for HOST and AUTH from one secret" do
    # Same encapsulation cannot be forced through the public API, so check
    # that proof keys differ from the wrap labels' perspective via two seals
    # being unequal, and that the labels themselves differ.
    refute_equal KW::HOST.wrap_key_info, KW::AUTH.wrap_key_info
    refute_equal KW::HOST.proof_key_info, KW::AUTH.proof_key_info
    refute_equal KW::HOST.wrap_key_info, KW::HOST.proof_key_info
    _, pub = pq_pair
    _, _, host_proof, _ = KW.seal(Random::Secure.random_bytes(32), pub, KW::HOST)
    _, _, auth_proof, _ = KW.seal(Random::Secure.random_bytes(32), pub, KW::AUTH)
    refute_equal host_proof, auth_proof
  end

  it "rejects wrong sizes and empty payloads" do
    priv, pub = pq_pair
    payload = Random::Secure.random_bytes(32)
    assert_raises(AgeSh::Error) { KW.seal(Bytes.new(0), pub, KW::AUTH) }
    assert_raises(AgeSh::Error) { KW.seal(payload, pub[0, 1215], KW::AUTH) }
    enc, sealed, _, _ = KW.seal(payload, pub, KW::AUTH)
    assert_raises(AgeSh::Error) { KW.open(enc[0, 1119], sealed, priv, pub, KW::AUTH) }
    assert_raises(AgeSh::Error) { KW.open(enc, sealed, priv, pub[0, 1215], KW::AUTH) }
    assert_raises(AgeSh::Error) { KW.open(enc, sealed[0, 16], priv, pub, KW::AUTH) }
    assert_raises(AgeSh::Error) { KW.open(enc, Bytes.new(0), priv, pub, KW::AUTH) }
  end
end
