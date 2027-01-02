module AgeSh
  # Reads framed records from an IO and decrypts them into a buffer the caller
  # owns, so a receive loop neither allocates buffers per record nor keeps a
  # payload alive beyond the next call.
  class RecordReader
    # `rekey` is the handler of the rekey records of a running session. The
    # reader consumes them, so no caller sees one; without a handler (before the
    # session has started) they are an error.
    def initialize(@transport : Transport::Session, @io : IO, @rekey : Rekey::Handler? = nil)
      # Holds one whole wire record; the header is read from its first bytes.
      @ciphertext = Bytes.new(Constants::MAX_RECORD_SIZE)
    end

    # Overwrites the ciphertext buffer. Call once the reader's lifetime ends;
    # the plaintext it hands out is a slice of the caller's own `dst`, which
    # the caller zeroizes itself.
    def wipe : Nil
      Age::Secure.zeroize(@ciphertext)
    end

    # Reads the next record into `dst`, which must hold a whole plaintext
    # record (tag byte included), and returns {tag, payload}. The payload is a
    # slice of `dst` and stays valid until the next call. A padded record is
    # unwrapped here, so a caller sees the inner tag and payload and never
    # TAG_PADDED. TAG_CHAFF is handed on (with an empty payload) because it is
    # still a sign of life; the caller ignores it.
    #
    # A rekey record is passed to the handler and never returned: the next
    # record is read after it, with whatever key the handler switched to.
    #
    # Returns nil only for a clean EOF: the stream ends before any byte of a
    # new frame header arrives. A partially read header, a partially read
    # record, a zero length and a length above MAX_RECORD_SIZE all raise
    # `Error`, so a truncated or desynchronized stream is never mistaken for a
    # clean end of the session.
    def next(dst : Bytes) : {UInt8, Bytes}?
      loop do
        record = read_record(dst)
        return unless record
        tag, payload = record
        return record unless Rekey.rekey_tag?(tag)
        (@rekey || raise Error.new("Rekey record outside a running session")).handle(tag, payload)
      end
    end

    private def read_record(dst : Bytes) : {UInt8, Bytes}?
      header = @ciphertext[0, Framer::FRAME_HEADER_SIZE]
      header_size = Framer.read_upto(@io, header)
      return if header_size == 0
      if header_size < Framer::FRAME_HEADER_SIZE
        raise Error.new("Truncated frame header: #{header_size} of #{Framer::FRAME_HEADER_SIZE} bytes")
      end

      # Compared while still unsigned: a hostile header of FF FF FF FF would
      # otherwise raise OverflowError from the Int32 cast before the size check
      # could reject it, escaping the AgeSh::Error handlers a caller has.
      length = IO::ByteFormat::BigEndian.decode(UInt32, header)
      raise Error.new("Invalid frame length: 0") if length == 0
      if length > Constants::MAX_RECORD_SIZE.to_u32
        raise Error.new("Frame too large: #{length} > #{Constants::MAX_RECORD_SIZE}")
      end

      size = length.to_i32
      record = @ciphertext[0, size]
      record_size = Framer.read_upto(@io, record)
      raise Error.new("Truncated frame: #{record_size} of #{size} bytes") if record_size < size

      tag, payload = @transport.recv_record(record, dst)
      case tag
      when Constants::TAG_PADDED
        unwrap(payload)
      when Constants::TAG_CHAFF
        # Chaff is only ever sent inside a padded record.
        raise Error.new("Chaff outside a padded record")
      when Constants::TAG_REKEY_REQUEST, Constants::TAG_REKEY_REPLY, Constants::TAG_REKEY_DONE
        raise Error.new("Rekey record outside a padded record")
      else
        {tag, payload}
      end
    end

    # `body` is a padded record's plaintext after its tag byte. Every check is
    # on lengths already known, so a hostile record raises `Error` and cannot
    # read out of bounds. The session ends on any of them.
    private def unwrap(body : Bytes) : {UInt8, Bytes}
      total = body.size + 1
      raise Error.new("Padded record of #{total} bytes is not a bucket size") unless Constants::EXEC_PAD_BUCKETS.includes?(total)
      length = IO::ByteFormat::BigEndian.decode(UInt16, body[0, 2]).to_i
      if length > body.size - (Constants::PADDED_HEADER_SIZE - 1)
        raise Error.new("Padded record claims #{length} payload bytes in #{total}")
      end
      inner = body[2]
      raise Error.new("Padded record inside a padded record") if inner == Constants::TAG_PADDED
      raise Error.new("Chaff with a payload") if inner == Constants::TAG_CHAFF && length != 0
      start = Constants::PADDED_HEADER_SIZE - 1
      raise Error.new("Padded record has non-zero padding") unless body[start + length, body.size - start - length].all?(&.zero?)
      {inner, body[start, length]}
    end
  end
end
