module AgeSh
  # Reads framed records from an IO and decrypts them into a buffer the caller
  # owns, so a receive loop neither allocates buffers per record nor keeps a
  # payload alive beyond the next call.
  class RecordReader
    def initialize(@transport : Transport::Session, @io : IO)
      # Holds one whole wire record; the header is read from its first bytes.
      @ciphertext = Bytes.new(Constants::MAX_RECORD_SIZE)
    end

    # Reads the next record into `dst`, which must hold a whole plaintext
    # record (tag byte included), and returns {tag, payload}. The payload is a
    # slice of `dst` and stays valid until the next call.
    #
    # Returns nil only for a clean EOF: the stream ends before any byte of a
    # new frame header arrives. A partially read header, a partially read
    # record, a zero length and a length above MAX_RECORD_SIZE all raise
    # `Error`, so a truncated or desynchronized stream is never mistaken for a
    # clean end of the session.
    def next(dst : Bytes) : {UInt8, Bytes}?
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

      @transport.recv_record(record, dst)
    end
  end
end
