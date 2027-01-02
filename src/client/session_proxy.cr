module AgeSh
  module Client
    # The data channel of an interactive session: stdin to the server, the
    # shell's output to stdout, and the shell's exit status at the end.
    module SessionProxy
      # The exit status when the server never reported one.
      NO_STATUS = 255

      # How long the server may take to report the status once local stdin has
      # ended. Longer than its own teardown escalation.
      END_TIMEOUT = 10.seconds

      # An authenticated server can send unknown tags at line rate, so the
      # warning is rate-limited like the server's own: one line a minute.
      UNKNOWN_TAG_LOG = Server::LogThrottle.new(60.seconds)

      # `status` is nil when the stream stopped without TAG_EXIT_CODE; `error`
      # is the first failure a pump ran into, if any.
      record Result, status : Int32?, error : Exception?

      # The exit status an interactive session ends with. A recorded proxy
      # error wins over the shell's status, the convention Pipeline.exit_status
      # uses for the copy path: input or output that could not be carried was
      # lost whatever the shell reported, so a shell that reported success must
      # not turn a broken proxy into a successful one.
      def self.exit_status(result : Result) : Int32
        return NO_STATUS if result.error
        result.status || NO_STATUS
      end

      private enum End
        Input
        Output
      end

      def self.run(
        transport : Transport::Session,
        socket : Socket,
        stdin : IO,
        stdout : IO,
        end_timeout : Time::Span = END_TIMEOUT,
        rekey_policy : Rekey::Policy = Rekey::Policy.new,
      ) : Result
        done = Channel(End).new(2)
        writer = Writer.new(transport, socket)
        pacer = Pacer.new(
          ->(tag : UInt8, payload : Bytes) { writer.send_padded(tag, payload) },
          -> { Pacer.client_linger },
          activates_on_submit: true,
        )
        pacer.start
        failure = Failure.new
        # The exit status crosses fibers like the failure does: on the timeout
        # path the main fiber reads it while the output fiber may still be
        # recording it, so under `--threads` the hand-off needs a guard too.
        status_lock = Mutex.new
        status : Int32? = nil

        # Fresh key material from time to time. Its records go through the
        # writer's lock like the pacer's, and are not paced themselves. The
        # timer stops when the session does.
        rekey = Rekey::Client.new(transport, writer, ->(ex : Exception) { rekey_failed(ex, failure, socket) }, rekey_policy)
        stop_rekey = Channel(Nil).new
        rekey.start(stop_rekey)

        # Fiber 1: stdin -> socket
        spawn do
          pump_input(stdin, pacer)
        rescue ex
          failure.record(ex) unless ex.is_a?(IO::Error)
        ensure
          # Anything pending goes out first, then the end; nothing after it.
          # Best effort, as a dead socket is not an error here.
          pacer.submit_control(Constants::TAG_SESSION_END, Bytes.empty, final: true) rescue nil
          done.send(End::Input) rescue nil
        end

        # Fiber 2: socket -> stdout
        spawn do
          reported = pump_output(RecordReader.new(transport, socket, rekey), stdout)
          status_lock.synchronize { status = reported }
        rescue ex
          failure.record(ex) unless ex.is_a?(IO::Error)
        ensure
          done.send(End::Output) rescue nil
        end

        trap_resize(pacer)

        begin
          wait_for_end(done, end_timeout)
        ensure
          Signal::WINCH.reset
          stop_rekey.close
          rekey.wipe
          pacer.close
          socket.close rescue nil
          pacer.wipe
        end

        Logger.debug("Proxy ended")
        reported = status_lock.synchronize { status }
        Result.new(reported, failure.get)
      end

      # A rekey fiber that failed. A closed socket is the session ending and
      # not an error of its own; anything else means the keys may be out of step,
      # so the session is ended and the failure reported.
      private def self.rekey_failed(ex : Exception, failure : Failure, socket : Socket) : Nil
        return Logger.debug("Rekey stopped: #{ex.message}") if ex.is_a?(IO::Error)
        failure.record(ex)
        socket.close rescue nil
      end

      private def self.pump_input(stdin : IO, pacer : Pacer) : Nil
        buf = Bytes.new(Constants::MAX_PAYLOAD_SIZE)
        begin
          loop do
            count = stdin.read(buf)
            break if count == 0
            break unless pacer.submit_data(buf[0, count])
          end
        ensure
          Age::Secure.zeroize(buf)
        end
      end

      # Writes the shell's output until the server is done, and returns the exit
      # status it reported, or nil when the stream ended without one.
      private def self.pump_output(reader : RecordReader, stdout : IO) : Int32?
        dst = Bytes.new(Constants::MAX_RECORD_SIZE)
        begin
          while record = reader.next(dst)
            tag, payload = record
            case tag
            when Constants::TAG_DATA
              stdout.write(payload)
              stdout.flush
            when Constants::TAG_CHAFF
              # Cover traffic: nothing to show.
            when Constants::TAG_EXIT_CODE
              return payload[0]?.try(&.to_i32)
            when Constants::TAG_SESSION_END
              break
            else
              Server::DataTags.warn_unknown(tag, UNKNOWN_TAG_LOG)
            end
          end
        ensure
          reader.wipe
          Age::Secure.zeroize(dst)
        end
        nil
      end

      # The server's stream decides when the session is over. The end of local
      # input only starts a bounded wait for it: closing straight away would
      # lose the status.
      private def self.wait_for_end(done : Channel(End), end_timeout : Time::Span) : Nil
        return unless done.receive.input?

        select
        when done.receive
        when timeout(end_timeout)
          Logger.debug("No end of session from the server within #{end_timeout}")
        end
      end

      # SIGWINCH -> resize. Crystal runs a trap on a fiber of its own, so the
      # handler can take the pacer's mutex like any other fiber. A failing resize
      # must not take the session down, but it is worth a line: a silent rescue
      # would hide a real handler bug.
      private def self.trap_resize(pacer : Pacer) : Nil
        Signal::WINCH.trap do
          Terminal.update_winsize
          rows, cols = Terminal.winsize
          send_resize(pacer, rows, cols)
        rescue ex
          Logger.debug("SIGWINCH handler failed: #{ex.message}")
        end
      end

      private def self.send_resize(pacer : Pacer, rows : UInt32, cols : UInt32) : Nil
        payload = Bytes.new(8)
        IO::ByteFormat::BigEndian.encode(rows, payload[0, 4])
        IO::ByteFormat::BigEndian.encode(cols, payload[4, 4])
        pacer.submit_control(Constants::TAG_WINDOW_RESIZE, payload)
      end
    end
  end
end
