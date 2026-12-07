module AgeSh
  module Server
    # What one data-channel record means for a PTY session. Kept out of
    # `Connection` so the tag mapping can be exercised without a socket, a
    # reader or a forked child; the resize work itself stays there.
    module DataTags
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
        when Constants::TAG_SESSION_END
          return false
        else
          Logger.warn("Unknown data channel tag: #{tag}")
        end
        true
      end
    end
  end
end
