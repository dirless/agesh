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
      clipped.each_char.map { |char| char.control? && char != '\t' ? '?' : char }.join
    end
  end
end
