module AgeSh
  # Length-prefixed message framing: [4 bytes big-endian length][payload].
  #
  # Used for pre-session protocol messages (raise on error) and the data
  # channel (report how many bytes a read produced, so a clean EOF can be told
  # from a truncated frame).
  module Framer
    FRAME_HEADER_SIZE = 4

    # Reads a length-prefixed message from the IO.
    # Raises Error on EOF or on a frame announcing more than `max` bytes; the
    # check happens on the header, before any payload is allocated or read, so
    # callers before authentication pass the exact bound of the message they
    # expect.
    def self.read_message(io : IO, max : Int32 = Constants::MAX_RECORD_SIZE) : Bytes
      buf = Bytes.new(FRAME_HEADER_SIZE)
      unless read_exact(io, buf)
        raise Error.new("Unexpected EOF reading frame header")
      end
      # Checked before narrowing: a hostile header of FF FF FF FF must be an
      # Error, never an OverflowError from a checked Int32 cast.
      length = IO::ByteFormat::BigEndian.decode(UInt32, buf)
      if max < 0 || length > max.to_u32
        raise Error.new("Frame too large: #{length} > #{max}")
      end
      size = length.to_i32
      payload = Bytes.new(size)
      if size > 0
        unless read_exact(io, payload)
          raise Error.new("Unexpected EOF reading frame payload")
        end
      end
      payload
    end

    # Encodes the length prefix in front of a record already sitting in `buffer`
    # at offset FRAME_HEADER_SIZE and returns the whole frame as one slice, so
    # that it can go to the wire in a single write. Nothing is copied. Raises
    # `Error` when the record does not fit in `buffer`.
    def self.frame(buffer : Bytes, payload_size : Int32) : Bytes
      if payload_size < 0 || payload_size > buffer.size - FRAME_HEADER_SIZE
        raise Error.new("Frame does not fit buffer: #{payload_size} bytes with #{buffer.size - FRAME_HEADER_SIZE} available")
      end
      frame = buffer[0, FRAME_HEADER_SIZE + payload_size]
      IO::ByteFormat::BigEndian.encode(payload_size.to_u32, frame[0, FRAME_HEADER_SIZE])
      frame
    end

    # Writes a frame produced by `frame` (or any already framed bytes) as-is.
    def self.write_frame(io : IO, frame : Bytes) : Nil
      io.write(frame)
      io.flush
    end

    # Writes a length-prefixed message. Used before a transport exists, so there
    # is no scratch buffer to frame into and the header goes out on its own.
    def self.write_message(io : IO, payload : Bytes) : Nil
      if payload.size > Constants::MAX_RECORD_SIZE
        raise Error.new("Payload too large: #{payload.size} > #{Constants::MAX_RECORD_SIZE}")
      end
      header = Bytes.new(FRAME_HEADER_SIZE)
      IO::ByteFormat::BigEndian.encode(payload.size.to_u32, header)
      io.write(header)
      io.write(payload)
      io.flush
    end

    # Reads until `buf` is full or the stream ends and returns how many bytes
    # it read. Zero means the stream ended before any byte of a new read
    # arrived, which is a clean EOF; a positive count below `buf.size` means it
    # ended part-way through. It loops because a socket read may return short.
    def self.read_upto(io : IO, buf : Bytes) : Int32
      offset = 0
      while offset < buf.size
        count = io.read(buf[offset, buf.size - offset])
        break if count.nil? || count == 0
        offset += count
      end
      offset
    end

    # Reads exactly `buf.size` bytes, returning false when the stream ended
    # first (true on success). Used where a short read and a clean EOF are both
    # failures; `read_upto` is the primitive that tells them apart.
    def self.read_exact(io : IO, buf : Bytes) : Bool
      read_upto(io, buf) == buf.size
    end
  end
end
