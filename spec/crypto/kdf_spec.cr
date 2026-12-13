require "../support/minitest_helper"

private def hex(text : String) : Bytes
  text.hexbytes
end

describe AgeSh::Crypto::KDF do
  it "matches RFC 5869 test case 1" do
    ikm = Bytes.new(22, 0x0b_u8)
    salt = hex("000102030405060708090a0b0c")
    info = hex("f0f1f2f3f4f5f6f7f8f9")
    prk = AgeSh::Crypto::KDF.extract(salt, ikm)
    assert_equal hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"), prk
    okm = AgeSh::Crypto::KDF.expand(prk, info, 42)
    assert_equal hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"), okm
  end

  it "matches RFC 5869 test case 3 (empty salt and info)" do
    ikm = Bytes.new(22, 0x0b_u8)
    prk = AgeSh::Crypto::KDF.extract(Bytes.new(0), ikm)
    assert_equal hex("19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"), prk
    okm = AgeSh::Crypto::KDF.expand(prk, Bytes.new(0), 42)
    assert_equal hex("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"), okm
  end

  it "agrees with Age::HKDF for a 32-byte output" do
    ikm = Random::Secure.random_bytes(40)
    salt = Random::Secure.random_bytes(32)
    info = "some/info".to_slice
    prk = AgeSh::Crypto::KDF.extract(salt, ikm)
    assert_equal Age::HKDF.sha256(ikm, salt, info, 32), AgeSh::Crypto::KDF.expand(prk, info, 32)
  end

  it "handles the maximum length and rejects bad lengths and PRK sizes" do
    prk = Random::Secure.random_bytes(32)
    assert_equal 255 * 32, AgeSh::Crypto::KDF.expand(prk, Bytes.new(0), 255 * 32).size
    assert_raises(AgeSh::Error) { AgeSh::Crypto::KDF.expand(prk, Bytes.new(0), 0) }
    assert_raises(AgeSh::Error) { AgeSh::Crypto::KDF.expand(prk, Bytes.new(0), 255 * 32 + 1) }
    assert_raises(AgeSh::Error) { AgeSh::Crypto::KDF.expand(Bytes.new(31), Bytes.new(0), 32) }
  end

  it "separates outputs by info" do
    prk = Random::Secure.random_bytes(32)
    refute_equal AgeSh::Crypto::KDF.expand(prk, "a".to_slice, 32), AgeSh::Crypto::KDF.expand(prk, "b".to_slice, 32)
  end
end
