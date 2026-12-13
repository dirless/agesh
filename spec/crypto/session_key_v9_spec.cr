require "../support/minitest_helper"

describe "AgeSh::Crypto::SessionKey.derive_hybrid" do
  it "is deterministic and matches the documented HKDF call" do
    a = Random::Secure.random_bytes(32)
    b = Random::Secure.random_bytes(32)
    h2 = Random::Secure.random_bytes(32)
    key = AgeSh::Crypto::SessionKey.derive_hybrid(a, b, h2)
    assert_equal 32, key.size
    assert_equal key, AgeSh::Crypto::SessionKey.derive_hybrid(a, b, h2)
    assert_equal Age::HKDF.sha256(a + b, h2, AgeSh::Constants::V9_TRANSPORT_INFO.to_slice, 32), key
  end

  it "depends on both secrets and on h2, and equals neither raw secret" do
    a = Random::Secure.random_bytes(32)
    b = Random::Secure.random_bytes(32)
    h2 = Random::Secure.random_bytes(32)
    key = AgeSh::Crypto::SessionKey.derive_hybrid(a, b, h2)
    refute_equal key, AgeSh::Crypto::SessionKey.derive_hybrid(Random::Secure.random_bytes(32), b, h2)
    refute_equal key, AgeSh::Crypto::SessionKey.derive_hybrid(a, Random::Secure.random_bytes(32), h2)
    refute_equal key, AgeSh::Crypto::SessionKey.derive_hybrid(a, b, Random::Secure.random_bytes(32))
    refute_equal key, AgeSh::Crypto::SessionKey.derive_hybrid(b, a, h2)
    refute_equal key, a
    refute_equal key, b
  end

  it "does not modify its inputs and rejects wrong sizes" do
    a = Random::Secure.random_bytes(32)
    b = Random::Secure.random_bytes(32)
    h2 = Random::Secure.random_bytes(32)
    copy = a.dup
    AgeSh::Crypto::SessionKey.derive_hybrid(a, b, h2)
    assert_equal copy, a
    assert_raises(AgeSh::Error) { AgeSh::Crypto::SessionKey.derive_hybrid(a[0, 31], b, h2) }
    assert_raises(AgeSh::Error) { AgeSh::Crypto::SessionKey.derive_hybrid(a, b[0, 31], h2) }
    assert_raises(AgeSh::Error) { AgeSh::Crypto::SessionKey.derive_hybrid(a, b, h2[0, 31]) }
  end
end
