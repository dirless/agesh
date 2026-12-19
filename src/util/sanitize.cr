module AgeSh
  # Text that came off the wire can end up in a terminal or a log line, where
  # control characters move the cursor, recolor the output, or start a new log
  # entry. Anything printed from a peer-supplied string goes through here first.
  module Sanitize
    # Longest run of peer text quoted in a message. Server-supplied errors and
    # usernames are short; anything longer is a likely log-flooding attempt.
    MAX_LENGTH = 200

    def self.text(value : String, limit : Int32 = MAX_LENGTH) : String
      clipped = value.size > limit ? "#{value[0, limit]}..." : value
      clipped.each_char.map { |char| unsafe?(char) ? '?' : char }.join
    end

    # `control?` covers the Unicode format characters too (bidirectional
    # overrides, zero-width characters), but not the two separators that some
    # log viewers show as a new line.
    private def self.unsafe?(char : Char) : Bool
      return false if char == '\t'
      char.control? || char == '\u2028' || char == '\u2029'
    end
  end
end
