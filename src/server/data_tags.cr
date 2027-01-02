module AgeSh
  module Server
    # What one data-channel record means for a PTY session. Kept out of
    # `Connection` so the tag mapping can be exercised without a socket, a
    # reader or a forked child; the resize work itself stays there.
    module DataTags
      # A client can send unknown tags as fast as it likes, so the warning is
      # rate-limited: one line each would let it fill the server's log.
      UNKNOWN_TAG_LOG = LogThrottle.new(60.seconds)

      def self.warn_unknown(tag : UInt8, throttle : LogThrottle = UNKNOWN_TAG_LOG) : Nil
        if line = throttle.line("tag", "Unknown data channel tag: #{tag}", forensic: true)
          Logger.warn(line)
        end
      end

      # Applies one decrypted record to `sink`, the PTY side of the session.
      # `on_resize` is called for a resize record only, with the record's
      # payload. Returns false when the record ends the session. Any other tag
      # is logged and ignored: it must not end a session.
      def self.dispatch(
        tag : UInt8,
        payload : Bytes,
        sink : IO,
        on_resize : Proc(Bytes, Nil),
      ) : Bool
        case tag
        when Constants::TAG_DATA
          sink.write(payload)
        when Constants::TAG_WINDOW_RESIZE
          on_resize.call(payload)
        when Constants::TAG_CHAFF
          # Only a sign of life: the caller has already noted the record.
        when Constants::TAG_SESSION_END
          return false
        else
          warn_unknown(tag)
        end
        true
      end
    end
  end
end
