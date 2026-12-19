require "../support/minitest_helper"

private alias T = AgeSh::Crypto::Transcript
private alias C = AgeSh::Constants

private def flip(bytes : Bytes, index : Int32) : Bytes
  copy = bytes.dup
  copy[index] ^= 1_u8
  copy
end

private def h1_inputs
  {Random::Secure.random_bytes(32), Random::Secure.random_bytes(1216), Random::Secure.random_bytes(1120), Random::Secure.random_bytes(1216)}
end

describe AgeSh::Crypto::Transcript do
  it "computes H1 deterministically and changes it with every input byte" do
    nonce, ek, ct, host = h1_inputs
    h1 = T.relay_binding(nonce, ek, ct, host)
    assert_equal 32, h1.size
    assert_equal h1, T.relay_binding(nonce, ek, ct, host)
    [0, 31].each { |i| refute_equal h1, T.relay_binding(flip(nonce, i), ek, ct, host) }
    [0, 1215].each { |i| refute_equal h1, T.relay_binding(nonce, flip(ek, i), ct, host) }
    [0, 1119].each { |i| refute_equal h1, T.relay_binding(nonce, ek, flip(ct, i), host) }
    [0, 1215].each { |i| refute_equal h1, T.relay_binding(nonce, ek, ct, flip(host, i)) }
    refute_equal h1, T.relay_binding(nonce, ek, ct, host, 10_u8)
    assert_equal h1, T.relay_binding(nonce, ek, ct, host, 11_u8)
  end

  it "rejects wrong sizes for H1" do
    nonce, ek, ct, host = h1_inputs
    assert_raises(AgeSh::Error) { T.relay_binding(nonce[0, 31], ek, ct, host) }
    assert_raises(AgeSh::Error) { T.relay_binding(nonce, ek[0, 1215], ct, host) }
    assert_raises(AgeSh::Error) { T.relay_binding(nonce, ek, ct[0, 1119], host) }
    assert_raises(AgeSh::Error) { T.relay_binding(nonce, ek, ct, host + Bytes.new(1)) }
  end

  it "computes H2 deterministically and changes it with every field" do
    h1 = Random::Secure.random_bytes(32)
    enc = Random::Secure.random_bytes(1120)
    sealed = Random::Secure.random_bytes(48)
    proof = Random::Secure.random_bytes(32)
    h2 = T.session_hash(h1, enc, sealed, proof)
    assert_equal h2, T.session_hash(h1, enc, sealed, proof)
    [0, 31].each { |i| refute_equal h2, T.session_hash(flip(h1, i), enc, sealed, proof) }
    [0, 1119].each { |i| refute_equal h2, T.session_hash(h1, flip(enc, i), sealed, proof) }
    [0, 47].each { |i| refute_equal h2, T.session_hash(h1, enc, flip(sealed, i), proof) }
    [0, 31].each { |i| refute_equal h2, T.session_hash(h1, enc, sealed, flip(proof, i)) }
    assert_raises(AgeSh::Error) { T.session_hash(h1[0, 31], enc, sealed, proof) }
    assert_raises(AgeSh::Error) { T.session_hash(h1, enc[0, 1119], sealed, proof) }
    assert_raises(AgeSh::Error) { T.session_hash(h1, enc, sealed[0, 47], proof) }
    assert_raises(AgeSh::Error) { T.session_hash(h1, enc, sealed, proof[0, 31]) }
  end

  it "computes the auth and host proofs" do
    key = Random::Secure.random_bytes(32)
    challenge = Random::Secure.random_bytes(32)
    h2 = Random::Secure.random_bytes(32)
    proof = T.auth_proof(key, challenge, h2)
    assert_equal proof, T.auth_proof(key, challenge, h2)
    refute_equal proof, T.auth_proof(flip(key, 0), challenge, h2)
    refute_equal proof, T.auth_proof(key, flip(challenge, 0), h2)
    refute_equal proof, T.auth_proof(key, challenge, flip(h2, 0))
    expected = Age::HMAC.digest(key, C::AUTH_PROOF_INFO.to_slice + challenge + h2)
    assert_equal expected, proof
    assert_raises(AgeSh::Error) { T.auth_proof(key[0, 31], challenge, h2) }
    assert_raises(AgeSh::Error) { T.auth_proof(key, challenge[0, 31], h2) }
    assert_raises(AgeSh::Error) { T.auth_proof(key, challenge, h2[0, 31]) }

    h1 = Random::Secure.random_bytes(32)
    host = T.host_proof(key, h1)
    assert_equal Age::HMAC.digest(key, h1), host
    refute_equal host, T.host_proof(key, flip(h1, 0))
    assert_raises(AgeSh::Error) { T.host_proof(key, h1[0, 31]) }
    assert_raises(AgeSh::Error) { T.host_proof(key[0, 31], h1) }
  end

  it "computes a key confirmation that the peer checks under its opposite direction" do
    transport = Random::Secure.random_bytes(32)
    client = AgeSh::Transport::Session.new(transport, AgeSh::Transport::Role::Client)
    server = AgeSh::Transport::Session.new(transport, AgeSh::Transport::Role::Server)
    h2 = Random::Secure.random_bytes(32)
    sent = T.confirmation(client.send, h2)
    assert_equal sent, T.confirmation(server.recv, h2)
    refute_equal sent, T.confirmation(client.recv, h2)
    refute_equal sent, T.confirmation(client.send, flip(h2, 0))
    assert_raises(AgeSh::Error) { T.confirmation(client.send, h2[0, 31]) }
  end

  it "keeps every label distinct and in the v11 namespace" do
    labels = [C::H1_INFO, C::H2_INFO, C::TRANSPORT_INFO, C::HOST_WRAP_KEY_INFO, C::HOST_PROOF_KEY_INFO,
              C::AUTH_WRAP_KEY_INFO, C::AUTH_PROOF_KEY_INFO, C::AUTH_PROOF_INFO, C::KEY_CONFIRM_INFO,
              C::SEND_INFO, C::RECV_INFO, C::CONFIRM_KEY_INFO]
    assert_equal labels.size, labels.uniq.size
    labels.each { |label| assert label.starts_with?("age-terminal.org/v11/") }
  end
end
