require "../support/minitest_helper"

private alias PQ = AgeSh::Crypto::PQKey

private def pq_keypair_bytes
  secret, public = PQ.generate
  seed = PQ.parse_secret(secret)
  {seed, PQ.public_from_secret(seed), secret, public}
end

describe AgeSh::Crypto::PQKey do
  it "round-trips a generated key through parse and derive" do
    seed, pub, secret, public = pq_keypair_bytes
    assert_equal pub, PQ.parse_public(public)
    assert_equal public, PQ.public_key_string(pub)
    assert_equal 32, seed.size
    assert secret.starts_with?(PQ::SECRET_PREFIX + "1")
    assert public.starts_with?("age1pq1")
  end

  it "produces strings of the exact documented length" do
    secret, public = PQ.generate
    assert_equal PQ::MAX_PUBLIC_KEY_CHARS, public.size
    assert_equal PQ::MAX_SECRET_KEY_CHARS, secret.size
  end

  it "accepts upper and lower case keys" do
    secret, public = PQ.generate
    assert_equal PQ.parse_secret(secret), PQ.parse_secret(secret.downcase)
    assert_equal PQ.parse_public(public), PQ.parse_public(public.upcase)
    assert_equal PQ.parse_public(public), PQ.parse_public("  #{public}\n")
  end

  it "refuses classical age keys" do
    classical = Age.keygen
    err = assert_raises(AgeSh::Error) { PQ.parse_public(classical.public_key.value) }
    assert_match(/not supported/, err.message.to_s)
    err = assert_raises(AgeSh::Error) { PQ.parse_secret(classical.secret_key.value) }
    assert_match(/not supported/, err.message.to_s)
  end

  it "refuses the wrong HRP" do
    assert_raises(AgeSh::Error) { PQ.parse_public(Age::Bech32.encode("age", Random::Secure.random_bytes(1216))) }
    assert_raises(AgeSh::Error) { PQ.parse_public(Age::Bech32.encode("age1pq", Random::Secure.random_bytes(32))) }
    assert_raises(AgeSh::Error) { PQ.parse_secret(Age::Bech32.encode("age-secret-key-pq-", Random::Secure.random_bytes(31)).upcase) }
    assert_raises(AgeSh::Error) { PQ.parse_secret(Age::Bech32.encode("other-", Random::Secure.random_bytes(32)).upcase) }
  end

  it "refuses a payload one byte off the exact size under the right HRP" do
    [1215, 1217].each do |size|
      assert_raises(AgeSh::Error) { PQ.parse_public(Age::Bech32.encode(PQ::PUBLIC_HRP, Random::Secure.random_bytes(size))) }
    end
    [31, 33].each do |size|
      assert_raises(AgeSh::Error) { PQ.parse_secret(Age::Bech32.encode("age-secret-key-pq-", Random::Secure.random_bytes(size)).upcase) }
    end
  end

  it "refuses over-long strings before decoding" do
    err = assert_raises(AgeSh::Error) { PQ.parse_public("age1pq1" + "q" * 3000) }
    assert_match(/too long/, err.message.to_s)
    assert_raises(AgeSh::Error) { PQ.parse_secret("AGE-SECRET-KEY-PQ-1" + "Q" * 3000) }
  end

  it "bounds decoding at the exact encoded key length" do
    assert_equal Age::Bech32.encoded_length(PQ::PUBLIC_HRP, PQ::PUBLIC_KEY_SIZE), PQ::MAX_PUBLIC_KEY_CHARS
    assert_equal Age::Bech32.encoded_length(PQ::SECRET_HRP, PQ::SECRET_KEY_SIZE), PQ::MAX_SECRET_KEY_CHARS
  end

  it "refuses strings past the encoded bound even when the character count fits" do
    # 1959 characters but 1960 bytes: the decoder's byte bound (the
    # max_length agesh passes) refuses it before any decoding work, so the
    # character-count pre-check never fires.
    wide = "age1pq1" + "q" * 1951 + "\u00e9"
    assert_equal PQ::MAX_PUBLIC_KEY_CHARS, wide.size
    err = assert_raises(AgeSh::Error) { PQ.parse_public(wide) }
    refute_match(/Public key is too long/, err.message.to_s)

    # Same shape for the secret key: 77 characters, 78 bytes.
    wide_secret = "AGE-SECRET-KEY-PQ-1" + "Q" * 57 + "\u00e9"
    assert_equal PQ::MAX_SECRET_KEY_CHARS, wide_secret.size
    err = assert_raises(AgeSh::Error) { PQ.parse_secret(wide_secret) }
    refute_match(/Invalid secret key: too long/, err.message.to_s)
  end

  it "refuses tagged identity encodings in either case" do
    # A payload short enough to pass the length pre-check, so the refusal is
    # the HRP check, not a side effect of the tagged HRPs being longer than
    # the secret key cap.
    seed = Random::Secure.random_bytes(16)
    ["age-secret-key-tag-", "age-secret-key-tagpq-"].each do |hrp|
      upper = Age::Bech32.encode(hrp, seed).upcase
      [upper, upper.downcase].each do |text|
        err = assert_raises(AgeSh::Error) { PQ.parse_secret(text) }
        assert_match(/expected an/, err.message.to_s)
      end
    end
  end

  it "turns garbage and bad checksums into AgeSh::Error" do
    _, public = PQ.generate
    secret, _ = PQ.generate
    bad_pub = public[0...-1] + (public[-1] == 'q' ? "p" : "q")
    bad_sec = secret[0...-1] + (secret[-1] == 'Q' ? "P" : "Q")
    assert_raises(AgeSh::Error) { PQ.parse_public(bad_pub) }
    assert_raises(AgeSh::Error) { PQ.parse_secret(bad_sec) }
    assert_raises(AgeSh::Error) { PQ.parse_public("garbage") }
    assert_raises(AgeSh::Error) { PQ.parse_public("") }
    assert_raises(AgeSh::Error) { PQ.parse_secret("not a key!") }
  end

  it "never puts secret key text in an error" do
    secret, _ = PQ.generate
    bad = secret[0...-1] + (secret[-1] == 'Q' ? "P" : "Q")
    err = assert_raises(AgeSh::Error) { PQ.parse_secret(bad) }
    refute_includes err.message.to_s, secret[20..]
  end

  it "rejects wrong sizes when deriving or encoding" do
    assert_raises(AgeSh::Error) { PQ.public_from_secret(Bytes.new(31)) }
    assert_raises(AgeSh::Error) { PQ.public_key_string(Bytes.new(32)) }
    assert_raises(AgeSh::Error) { PQ.expand(Bytes.new(33)) }
  end

  it "round-trips encap and decap" do
    seed, pub, _, _ = pq_keypair_bytes
    key = PQ.expand(seed)
    secret, ct = PQ.encap(pub)
    assert_equal PQ::SHARED_SECRET_SIZE, secret.size
    assert_equal PQ::CIPHERTEXT_SIZE, ct.size
    assert_equal secret, PQ.decap(key, ct)
  end

  it "rejects every bad key exchange with one uniform message" do
    seed, pub, _, _ = pq_keypair_bytes
    key = PQ.expand(seed)
    zero_x25519 = pub.dup
    zero_x25519[PQ::PUBLIC_KEY_SIZE - 32, 32].fill(0_u8)
    unreduced = pub.dup
    unreduced[0] = 0xFF_u8
    unreduced[1] = 0xFF_u8
    messages = [
      assert_raises(AgeSh::Error) { PQ.decap(key, Bytes.new(10)) },
      assert_raises(AgeSh::Error) { PQ.encap(Bytes.new(10)) },
      assert_raises(AgeSh::Error) { PQ.encap(zero_x25519) },
      assert_raises(AgeSh::Error) { PQ.encap(unreduced) },
    ].map(&.message.to_s)
    assert_equal ["X-Wing key exchange rejected"], messages.uniq
  end

  it "computes a deterministic display fingerprint" do
    _, pub_a, _, _ = pq_keypair_bytes
    _, pub_b, _, _ = pq_keypair_bytes
    assert_equal PQ.fingerprint(pub_a), PQ.fingerprint(pub_a)
    assert PQ.fingerprint(pub_a).starts_with?("SHA256:")
    refute_includes PQ.fingerprint(pub_a), "="
    refute_equal PQ.fingerprint(pub_a), PQ.fingerprint(pub_b)
  end
end
