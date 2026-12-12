require "../support/minitest_helper"

describe AgeSh::Crypto::AuthWrap do
  it "wraps and unwraps the challenge and transcript payload" do
    keypair = Age.keygen
    payload = Random::Secure.random_bytes(AgeSh::Constants::CHALLENGE_SIZE + AgeSh::Crypto::Transcript::DIGEST_SIZE)

    _, recipient_pub_bytes = Age::Bech32.decode(keypair.public_key.value)
    _, secret_key_bytes = Age::Bech32.decode(keypair.secret_key.value.downcase)

    ephem_pub, wrapped = AgeSh::Crypto::AuthWrap.wrap(payload, recipient_pub_bytes, AgeSh::Constants::AUTH_WRAP_INFO)
    assert_equal 32, ephem_pub.size
    assert_equal 64 + 16, wrapped.size # payload + tag

    recovered = AgeSh::Crypto::AuthWrap.unwrap(ephem_pub, wrapped, secret_key_bytes, recipient_pub_bytes, AgeSh::Constants::AUTH_WRAP_INFO)
    assert_equal payload, recovered
  end

  it "wraps payloads of any length" do
    keypair = Age.keygen
    _, recipient_pub_bytes = Age::Bech32.decode(keypair.public_key.value)
    _, secret_key_bytes = Age::Bech32.decode(keypair.secret_key.value.downcase)

    [1, 32, 100].each do |size|
      payload = Random::Secure.random_bytes(size)
      ephem_pub, wrapped = AgeSh::Crypto::AuthWrap.wrap(payload, recipient_pub_bytes, AgeSh::Constants::AUTH_WRAP_INFO)
      assert_equal size + 16, wrapped.size
      assert_equal payload, AgeSh::Crypto::AuthWrap.unwrap(ephem_pub, wrapped, secret_key_bytes, recipient_pub_bytes, AgeSh::Constants::AUTH_WRAP_INFO)
    end
  end

  it "rejects an empty payload" do
    keypair = Age.keygen
    _, recipient_pub_bytes = Age::Bech32.decode(keypair.public_key.value)

    assert_raises(AgeSh::Error) do
      AgeSh::Crypto::AuthWrap.wrap(Bytes.new(0), recipient_pub_bytes, AgeSh::Constants::AUTH_WRAP_INFO)
    end
  end

  it "fails to unwrap with wrong secret key" do
    keypair = Age.keygen
    wrong_keypair = Age.keygen
    challenge = Random::Secure.random_bytes(32)

    _, recipient_pub_bytes = Age::Bech32.decode(keypair.public_key.value)
    _, wrong_sec_bytes = Age::Bech32.decode(wrong_keypair.secret_key.value.downcase)
    _, wrong_pub_bytes = Age::Bech32.decode(wrong_keypair.public_key.value)

    ephem_pub, wrapped = AgeSh::Crypto::AuthWrap.wrap(challenge, recipient_pub_bytes, AgeSh::Constants::AUTH_WRAP_INFO)

    assert_raises(AgeSh::Error) do
      AgeSh::Crypto::AuthWrap.unwrap(ephem_pub, wrapped, wrong_sec_bytes, wrong_pub_bytes, AgeSh::Constants::AUTH_WRAP_INFO)
    end
  end

  it "fails to unwrap a wrapped payload that is shorter than a tag" do
    keypair = Age.keygen
    _, recipient_pub_bytes = Age::Bech32.decode(keypair.public_key.value)
    _, secret_key_bytes = Age::Bech32.decode(keypair.secret_key.value.downcase)

    ephem_pub, _ = AgeSh::Crypto::AuthWrap.wrap(Random::Secure.random_bytes(32), recipient_pub_bytes, AgeSh::Constants::AUTH_WRAP_INFO)

    assert_raises(AgeSh::Error) do
      AgeSh::Crypto::AuthWrap.unwrap(ephem_pub, Bytes.new(16), secret_key_bytes, recipient_pub_bytes, AgeSh::Constants::AUTH_WRAP_INFO)
    end
  end

  it "produces different wrapped values each time" do
    keypair = Age.keygen
    challenge = Random::Secure.random_bytes(32)

    _, recipient_pub_bytes = Age::Bech32.decode(keypair.public_key.value)

    _, wrapped1 = AgeSh::Crypto::AuthWrap.wrap(challenge, recipient_pub_bytes, AgeSh::Constants::AUTH_WRAP_INFO)
    _, wrapped2 = AgeSh::Crypto::AuthWrap.wrap(challenge, recipient_pub_bytes, AgeSh::Constants::AUTH_WRAP_INFO)
    refute_equal wrapped1, wrapped2 # different ephemeral key each time
  end

  # The age shard raises its own Age::Error for a low-order point. Those values
  # come straight off the wire, so they must surface as this project's protocol
  # error instead of an unhandled exception in the caller.
  it "reports a low-order recipient key as a protocol error when wrapping" do
    payload = Random::Secure.random_bytes(32)

    error = assert_raises(AgeSh::Error) do
      AgeSh::Crypto::AuthWrap.wrap(payload, Bytes.new(32), AgeSh::Constants::AUTH_WRAP_INFO)
    end
    assert_includes error.message.to_s, "X25519"
  end

  it "reports a low-order ephemeral key as a protocol error when unwrapping" do
    keypair = Age.keygen
    _, pub_bytes = Age::Bech32.decode(keypair.public_key.value)
    _, secret_bytes = Age::Bech32.decode(keypair.secret_key.value.downcase)

    error = assert_raises(AgeSh::Error) do
      AgeSh::Crypto::AuthWrap.unwrap(Bytes.new(32), Bytes.new(17), secret_bytes, pub_bytes, AgeSh::Constants::AUTH_WRAP_INFO)
    end
    assert_includes error.message.to_s, "X25519"
  end

  describe "domain separation" do
    it "does not open a wrap made with the age X25519 label" do
      keypair = Age.keygen
      _, pub_bytes = Age::Bech32.decode(keypair.public_key.value)
      _, secret_bytes = Age::Bech32.decode(keypair.secret_key.value.downcase)
      payload = Random::Secure.random_bytes(64)

      # Same salt, label and zero nonce as the age file X25519 stanza.
      ephem_pub, wrapped = AgeSh::Crypto::AuthWrap.wrap(payload, pub_bytes, Age::X25519_INFO)

      assert_equal payload, AgeSh::Crypto::AuthWrap.unwrap(ephem_pub, wrapped, secret_bytes, pub_bytes, Age::X25519_INFO)
      assert_raises(AgeSh::Error) do
        AgeSh::Crypto::AuthWrap.unwrap(ephem_pub, wrapped, secret_bytes, pub_bytes, AgeSh::Constants::AUTH_WRAP_INFO)
      end
    end

    it "keeps the auth and host labels apart" do
      keypair = Age.keygen
      _, pub_bytes = Age::Bech32.decode(keypair.public_key.value)
      _, secret_bytes = Age::Bech32.decode(keypair.secret_key.value.downcase)
      payload = Random::Secure.random_bytes(64)

      [{AgeSh::Constants::AUTH_WRAP_INFO, AgeSh::Constants::HOST_WRAP_INFO},
       {AgeSh::Constants::HOST_WRAP_INFO, AgeSh::Constants::AUTH_WRAP_INFO}].each do |made, tried|
        ephem_pub, wrapped = AgeSh::Crypto::AuthWrap.wrap(payload, pub_bytes, made)
        assert_raises(AgeSh::Error) do
          AgeSh::Crypto::AuthWrap.unwrap(ephem_pub, wrapped, secret_bytes, pub_bytes, tried)
        end
      end
      refute_equal AgeSh::Constants::AUTH_WRAP_INFO, Age::X25519_INFO
    end
  end
end
