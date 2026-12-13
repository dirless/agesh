require "age-crystal"

module AgeSh
  module Crypto
    # HKDF (RFC 5869) with Extract and Expand as separate steps, so one
    # pseudorandom key can feed several labelled outputs.
    module KDF
      HASH_SIZE  = 32
      MAX_LENGTH = 255 * HASH_SIZE

      # PRK = HMAC-SHA256(salt, ikm).
      def self.extract(salt : Bytes, ikm : Bytes) : Bytes
        Age::HMAC.digest(salt, ikm)
      end

      # OKM = T(1) || T(2) || ..., T(i) = HMAC(prk, T(i-1) || info || i).
      def self.expand(prk : Bytes, info : Bytes, length : Int32) : Bytes
        raise Error.new("PRK must be #{HASH_SIZE} bytes") unless prk.size == HASH_SIZE
        raise Error.new("Output length must be 1..#{MAX_LENGTH}") unless 1 <= length <= MAX_LENGTH

        output = Bytes.new(length)
        block = Bytes.new(0)
        offset = 0
        counter = 1
        while offset < length
          input = Bytes.new(block.size + info.size + 1)
          block.copy_to(input)
          info.copy_to(input + block.size)
          input[input.size - 1] = counter.to_u8
          Age::Secure.zeroize(block)
          block = Age::HMAC.digest(prk, input)
          Age::Secure.zeroize(input)
          take = Math.min(HASH_SIZE, length - offset)
          block[0, take].copy_to(output + offset)
          offset += take
          counter += 1
        end
        Age::Secure.zeroize(block)
        output
      end
    end
  end
end
