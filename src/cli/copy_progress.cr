require "openrsync-crystal-core"

module AgeSh
  module CopyCLI
    # One progress line for the whole copy, redrawn while data moves.
    #
    # The core reports a file only when it ends, which shows nothing during one
    # large file. The bytes therefore come from the session stream, which calls
    # `tick` as it moves them, and the core's reports only supply the file
    # counts. They are bytes on the session, so a compressed or delta copy shows
    # fewer than the files hold, and there is no percentage.
    class CopyProgress < OpenRsyncCrystalCore::Progress
      # The least time between two redraws.
      REDRAW = 0.2.seconds

      @files = 0_i64
      @check = ""
      @drawn_width = 0
      @finished = false

      def initialize(@out : IO, @stream : SessionStream, @redraw : Time::Span = REDRAW)
        super(@out)
        @begun = Time.instant
        @drawn_at = @begun
        @stream.on_traffic = -> { tick }
      end

      # A file is about to move: nothing to show until data does.
      def start : Nil
      end

      def update(so_far : Int64, total : Int64, finished : Bool,
                 remaining : Int64, entries : Int64 = remaining,
                 incremental : Bool = false) : Nil
        return unless finished
        @files += 1
        @check = ", #{incremental ? "ir" : "to"}-chk=#{remaining}/#{entries}"
        tick
      end

      # Redraws the line if the last one is old enough.
      def tick : Nil
        return if @finished
        now = Time.instant
        return if now - @drawn_at < @redraw
        @drawn_at = now
        draw(now)
      end

      # Draws the totals and ends the line. Later calls do nothing.
      def finish : Nil
        return if @finished
        @finished = true
        draw(Time.instant)
        @out << '\n'
        @out.flush
      end

      private def draw(now : Time::Instant) : Nil
        seconds = (now - @begun).total_seconds
        bytes = @stream.sent + @stream.received
        rate = seconds > 0 ? (bytes / seconds).to_i64 : 0_i64
        whole = seconds.to_i64
        clock = "%d:%02d:%02d" % {whole // 3600, whole % 3600 // 60, whole % 60}
        line = "#{bytes.humanize_bytes}  #{rate.humanize_bytes}/s  #{clock}  (xfr##{@files}#{@check})"
        # Padded over the previous line, which may have been longer.
        @out << '\r' << line.ljust(@drawn_width)
        @drawn_width = line.size
        @out.flush
      end
    end
  end
end
