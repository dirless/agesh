module AgeSh
  # Length-prefixed message framing: [4 bytes big-endian length][payload].
  #
  # Used for pre-session protocol messages (raise on error) and the data
  # channel proxy (return bool for clean EOF handling).
  module Framer
    FRAME_HEADER_SIZE = 4

    # Reads a length-prefixed message from the IO.
    # Raises Error on EOF or oversized frame.
    def self.read_message(io : IO) : Bytes
      buf = Bytes.new(FRAME_HEADER_SIZE)
      unless read_exact(io, buf)
        raise Error.new("Unexpected EOF reading frame header")
      end
      length = IO::ByteFormat::BigEndian.decode(UInt32, buf)
      raise Error.new("Frame too large: #{length} > #{Constants::MAX_RECORD_SIZE}") if length > Constants::MAX_RECORD_SIZE
      payload = Bytes.new(length)
      if length > 0
        unless read_exact(io, payload)
          raise Error.new("Unexpected EOF reading frame payload")
        end
      end
      payload
    end

    # Encodes the length prefix in front of a record already sitting in `buffer`
    # and returns the whole frame as one slice, so that it can go to the wire in
    # a single write. `buffer` must have FRAME_HEADER_SIZE bytes of room before
    # the record at offset 0. Nothing is copied.
    def self.frame(buffer : Bytes, payload_size : Int32) : Bytes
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

    # Read exactly `buf.size` bytes, returning false on EOF (true on success).
    # Used by the data channel proxy.
    def self.read_exact(io : IO, buf : Bytes) : Bool
      offset = 0
      while offset < buf.size
        count = io.read(buf[offset, buf.size - offset])
        return false if count.nil? || count == 0
        offset += count
      end
      true
    end
  end
end
