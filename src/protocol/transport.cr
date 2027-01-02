require "age-crystal"

module AgeSh
  # Counter-based ChaCha20-Poly1305 transport cipher.
  #
  # Each direction (send/recv) uses a unique key derived via HKDF from the
  # transport key, with a 4-byte counter in the last 4 bytes of a 12-byte nonce.
  # This gives 2^32 - 1 records per direction (256 TiB at 64 KiB per record).
  # After every RATCHET_INTERVAL records a direction replaces its key by a
  # one-way function of it, in step on both ends; the counter is not reset.
  # Authentication ratchets both directions once its key confirmation succeeds,
  # so the initial keys live only for the authentication records. A rekey (see
  # Rekey) mixes fresh key material into a direction's key.
  module Transport
    NONCE_SIZE = 12
    TAG_SIZE   = 16 # Poly1305 tag

    enum Role
      Client
      Server
    end

    # One direction of the encrypted channel.
    class Direction
      @key : Bytes
      @mac_key : Bytes
      @counter : UInt32
      @nonce_buf : Bytes
      @wiped = false
      @mac_wiped = false
      # Records handled with the current key.
      @used = 0
      # Ciphertext bytes sealed or opened so far, for the rekey trigger. It is
      # read from another fiber, where a stale value only moves a trigger.
      getter bytes : UInt64 = 0_u64

      # `counter` is the first nonce counter to use. Sessions start at zero;
      # specs use it to start a direction at the end of the 32-bit range.
      def initialize(@key : Bytes, counter : UInt32 = 0_u32)
        @mac_key = Age::HKDF.sha256(@key, Bytes.new(0), Constants::CONFIRM_KEY_INFO.to_slice, 32)
        @counter = counter
        @nonce_buf = Bytes.new(NONCE_SIZE)
      end

      # Build the next nonce: [8 zero bytes][4-byte BE counter]
      private def next_nonce : Bytes
        # A wiped key is all zeros, which is a key everybody knows.
        raise Error.new("Transport keys have been wiped") if @wiped
        raise Error.new("Transport counter exhausted") if @counter == UInt32::MAX
        IO::ByteFormat::BigEndian.encode(@counter, @nonce_buf[8, 4])
        @counter += 1
        @nonce_buf
      end

      # Overwrites the keys. Every later use raises. Idempotent.
      def wipe : Nil
        @wiped = true
        Age::Secure.zeroize(@key, @mac_key)
      end

      # Called after each record that was sealed or opened. Both ends count the
      # same records, so after RATCHET_INTERVAL of them both replace the key by
      # a one-way function of it: a later leak of the key does not open the
      # records before it. The nonce counter keeps counting.
      private def record_done : Nil
        @used += 1
        return if @used < Constants::RATCHET_INTERVAL
        ratchet
      end

      # Replaces the key by a one-way function of it and wipes the confirmation
      # key, restarting the batch. The nonce counter keeps counting. Beside the
      # ratchet boundary, `Session#ratchet_post_auth` calls it on both directions
      # once authentication's key confirmation has gone out and been verified,
      # so the initial keys live only for the authentication records.
      def ratchet : Nil
        raise Error.new("Transport keys have been wiped") if @wiped
        # The confirmation key came from the first record key and has done its
        # job by now; leaving it would keep a secret of the old key around.
        unless @mac_wiped
          Age::Secure.zeroize(@mac_key)
          @mac_wiped = true
        end
        next_key = Age::HKDF.sha256(@key, Bytes.new(0), Constants::RATCHET_INFO.to_slice, 32)
        next_key.copy_to(@key)
        Age::Secure.zeroize(next_key)
        @used = 0
      end

      # Mixes the shared secret of a fresh X-Wing exchange into the key:
      #
      #   key = HKDF-SHA256(ikm = secret, salt = key, info = REKEY_INFO || binding)
      #
      # `binding` is the hash of the exchange (Rekey.binding). The old key is the
      # salt, so the new one depends on both: whoever saw only the old key and
      # the wire cannot derive it. Both ends call this at the same record of the
      # stream, after the ratchet step of that record, so they agree even when
      # it falls on a ratchet boundary. The nonce counter keeps counting. Like
      # the ratchet it restarts the batch and wipes the confirmation key.
      def rekey(secret : Bytes, binding : Bytes) : Nil
        raise Error.new("Transport keys have been wiped") if @wiped
        info = Bytes.new(Constants::REKEY_INFO.bytesize + binding.size)
        Constants::REKEY_INFO.to_slice.copy_to(info)
        binding.copy_to(info + Constants::REKEY_INFO.bytesize)
        next_key = Age::HKDF.sha256(secret, @key, info, 32)
        next_key.copy_to(@key)
        Age::Secure.zeroize(next_key)
        unless @mac_wiped
          Age::Secure.zeroize(@mac_key)
          @mac_wiped = true
        end
        @used = 0
      end

      # A record that does not open ends the direction for good: the stream is
      # forged or out of step, and nothing after it may be trusted.
      private def failed(message : String?) : NoReturn
        wipe
        raise Error.new(message)
      end

      # Encrypt a payload. Returns ciphertext + tag.
      def encrypt(payload : Bytes) : Bytes
        nonce = next_nonce
        begin
          sealed = Age::ChaCha20Poly1305.encrypt(@key, nonce, payload)
        rescue ex : Age::Error
          raise Error.new(ex.message)
        end
        @bytes &+= sealed.size
        record_done
        sealed
      end

      # Encrypt `payload` into `dst`, which must hold payload.size + TAG_SIZE
      # bytes, and return ciphertext + tag as a slice of it. Allocates nothing;
      # `dst` must not overlap `payload`.
      def encrypt(payload : Bytes, dst : Bytes) : Bytes
        nonce = next_nonce
        Age::ChaCha20Poly1305.encrypt(@key, nonce, payload, dst)
        @bytes &+= payload.size + TAG_SIZE
        record_done
        dst[0, payload.size + TAG_SIZE]
      end

      # HMAC-SHA256 of `data` under this direction's MAC key, which is derived
      # from the record key so that no key serves two primitives. Used for the key
      # confirmation the peers exchange once the session keys are derived: the
      # peer verifies it under its own opposite-direction key, which proves both
      # ends hold the same session keys. It does not consume a nonce.
      def mac(data : Bytes) : Bytes
        raise Error.new("Transport keys have been wiped") if @wiped
        raise Error.new("Confirmation key has been wiped") if @mac_wiped
        Age::HMAC.digest(@mac_key, data)
      end

      # Decrypt a record (ciphertext + tag). Returns plaintext.
      def decrypt(record : Bytes) : Bytes
        failed("Record too short for Poly1305 tag") if record.size < TAG_SIZE
        nonce = next_nonce
        begin
          plain = Age::ChaCha20Poly1305.decrypt(@key, nonce, record)
        rescue ex : Age::Error
          failed(ex.message)
        end
        @bytes &+= record.size
        record_done
        plain
      end

      # Decrypt `record` into `dst`, which must hold record.size - TAG_SIZE bytes,
      # and return the plaintext as a slice of it. Allocates nothing; `dst` must
      # not overlap `record`. `dst` is left untouched when the tag does not match.
      def decrypt(record : Bytes, dst : Bytes) : Bytes
        failed("Record too short for Poly1305 tag") if record.size < TAG_SIZE
        nonce = next_nonce
        begin
          Age::ChaCha20Poly1305.decrypt(@key, nonce, record, dst)
        rescue ex : Age::Error
          failed(ex.message)
        end
        @bytes &+= record.size
        record_done
        dst[0, record.size - TAG_SIZE]
      end
    end

    # Full bidirectional transport session with separate send/recv directions.
    #
    # The role parameter ensures that:
    #   client.send_key == server.recv_key
    #   server.send_key == client.recv_key
    class Session
      getter send : Direction
      getter recv : Direction

      # Sealing a record needs one buffer for [tag][payload] and one for the
      # ciphertext. They are reused for every record so that sending allocates
      # nothing in the steady state. Writers of a session serialize (one fiber,
      # or the mutex in the exec proxy), so a single pair is enough.
      @seal_inner : Bytes
      @seal_out : Bytes

      def initialize(transport_key : Bytes, @role : Role)
        # Client sends with SEND_INFO, server receives with SEND_INFO.
        # Server sends with RECV_INFO, client receives with RECV_INFO.
        send_key = Age::HKDF.sha256(transport_key, Bytes.new(0), Constants::SEND_INFO.to_slice, 32)
        recv_key = Age::HKDF.sha256(transport_key, Bytes.new(0), Constants::RECV_INFO.to_slice, 32)

        case @role
        in Role::Client
          @send = Direction.new(send_key)
          @recv = Direction.new(recv_key)
        in Role::Server
          @send = Direction.new(recv_key)
          @recv = Direction.new(send_key)
        end

        @seal_inner = Bytes.new(Constants::MAX_PAYLOAD_SIZE + 1)
        @seal_out = Bytes.new(Framer::FRAME_HEADER_SIZE + Constants::MAX_RECORD_SIZE)
      end

      # Ciphertext bytes of every record sent and received so far.
      def traffic : UInt64
        @send.bytes &+ @recv.bytes
      end

      # Ratchets both directions once authentication's key confirmation has
      # gone out and been verified on both ends, so the initial keys live only
      # for the authentication records and the confirmation keys are wiped.
      # The nonce counters keep counting. Each end calls it after the last
      # record it sealed or opened under the initial keys, so the two stay in
      # step.
      def ratchet_post_auth : Nil
        @send.ratchet
        @recv.ratchet
      end

      # Overwrites both directions' keys and the last plaintext sealed. Call it
      # when the session is over; every later use raises.
      def wipe : Nil
        @send.wipe
        @recv.wipe
        Age::Secure.zeroize(@seal_inner)
      end

      # Seal a record and frame it, ready for `Framer.write_frame`.
      # Wire format: [4-byte BE length][encrypted [1-byte tag][payload] + tag]
      #
      # The returned slice points into this session's scratch space, so it has to
      # be written to the wire before the next record is sent. Sealing straight
      # into the scratch buffer at the frame header's offset is what lets the
      # whole frame go out in one write instead of a header write plus a record
      # write.
      def send_frame(tag : UInt8, payload : Bytes) : Bytes
        if payload.size > Constants::MAX_PAYLOAD_SIZE
          raise Error.new("Payload too large: #{payload.size} > #{Constants::MAX_PAYLOAD_SIZE}")
        end
        inner = @seal_inner[0, 1 + payload.size]
        inner[0] = tag
        payload.copy_to(inner[1, payload.size])
        seal(inner)
      end

      # Seal a record of a PTY session padded to a bucket size, so that a
      # keystroke and a short line look alike on the wire. A payload that fits
      # no bucket goes out as a plain record, which is the bulk path and costs
      # nothing extra. The same slice rule as `send_frame` applies.
      #
      # `buckets` are the sizes to pad to: shell sessions use the default, command
      # sessions pass Constants::EXEC_PAD_BUCKETS.
      def send_padded(tag : UInt8, payload : Bytes, buckets = Constants::PAD_BUCKETS) : Bytes
        raise Error.new("A padded record cannot wrap another") if tag == Constants::TAG_PADDED
        needed = Constants::PADDED_HEADER_SIZE + payload.size
        bucket = buckets.find { |size| size >= needed }
        return send_frame(tag, payload) unless bucket

        inner = @seal_inner[0, bucket]
        inner[0] = Constants::TAG_PADDED
        IO::ByteFormat::BigEndian.encode(payload.size.to_u16, inner[1, 2])
        inner[3] = tag
        payload.copy_to(inner[Constants::PADDED_HEADER_SIZE, payload.size])
        inner[needed, bucket - needed].fill(0_u8)
        seal(inner)
      end

      # Seal a record whose plaintext is already laid out as the wire wants it:
      # `framed[0]` is the channel tag and `framed[1, ..]` the payload. This is
      # the bulk path: a reader can fill the payload straight into a buffer with
      # one byte of headroom for the tag, so nothing is copied on the way in.
      # `framed` must not alias this session's scratch space, and the returned
      # slice follows the same rule as `send_frame`'s.
      def send_prefaced(framed : Bytes) : Bytes
        if framed.size < 1 || framed.size - 1 > Constants::MAX_PAYLOAD_SIZE
          raise Error.new("Payload too large: #{framed.size - 1} > #{Constants::MAX_PAYLOAD_SIZE}")
        end
        seal(framed)
      end

      # The bulk path of a command session. Like `send_prefaced`, but a record
      # whose payload fits one of the command session buckets is padded, so the
      # short last record of a burst does not show its exact size. Only that
      # tail pays the copy into the padded layout: a record too big for the last
      # bucket (a full read, or one of the last 3 sizes below it) is sealed in
      # place as it is.
      def send_bulk(framed : Bytes) : Bytes
        if framed.size < 1 || framed.size - 1 > Constants::MAX_PAYLOAD_SIZE
          raise Error.new("Payload too large: #{framed.size - 1} > #{Constants::MAX_PAYLOAD_SIZE}")
        end
        if Constants::PADDED_HEADER_SIZE + framed.size - 1 <= Constants::EXEC_PAD_BUCKETS.last
          send_padded(framed[0], framed[1, framed.size - 1], Constants::EXEC_PAD_BUCKETS)
        else
          seal(framed)
        end
      end

      private def seal(inner : Bytes) : Bytes
        sealed = @send.encrypt(inner, @seal_out[Framer::FRAME_HEADER_SIZE, @seal_out.size - Framer::FRAME_HEADER_SIZE])
        Framer.frame(@seal_out, sealed.size)
      end

      # Decrypt a received record. Returns {tag, payload}.
      def recv_record(record : Bytes) : {UInt8, Bytes}
        decrypted = @recv.decrypt(record)
        raise Error.new("Decrypted record too short") if decrypted.size < 1
        {decrypted[0], decrypted[1, decrypted.size - 1]}
      end

      # Decrypt a received record into `dst`, which must hold record.size -
      # TAG_SIZE bytes (a whole plaintext record, tag included). Returns {tag,
      # payload}, both slices of `dst`, valid until it is next written into.
      def recv_record(record : Bytes, dst : Bytes) : {UInt8, Bytes}
        decrypted = @recv.decrypt(record, dst)
        raise Error.new("Decrypted record too short") if decrypted.size < 1
        {decrypted[0], decrypted[1, decrypted.size - 1]}
      end
    end
  end
end
