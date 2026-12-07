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
    # slice of `dst` and stays valid until the next call. Returns nil at EOF,
    # and for a length of zero or above MAX_RECORD_SIZE, which the peer never
    # sends and which the data channel treats as the end of the stream.
    def next(dst : Bytes) : {UInt8, Bytes}?
      header = @ciphertext[0, Framer::FRAME_HEADER_SIZE]
      return unless Framer.read_exact(@io, header)

      length = IO::ByteFormat::BigEndian.decode(UInt32, header)
      return if length == 0 || length > Constants::MAX_RECORD_SIZE

      record = @ciphertext[0, length]
      return unless Framer.read_exact(@io, record)

      @transport.recv_record(record, dst)
    end
  end
end
