require "age-crystal"

module AgeSh
  # Fresh key material inside a running session.
  #
  # The ratchet only moves keys forward, so whoever reads the keys of a running
  # session once can follow it to its end. A rekey mixes in the secret of a new
  # X-Wing exchange that runs inside the encrypted channel, which locks such an
  # attacker out again. It does not help against one who stays in the process or
  # takes over the connection with the keys they have: the exchange is only
  # authenticated by the current keys.
  #
  # Three records, always inner records of padded ones, only on the data channel:
  #
  #   client -> server  TAG_REKEY_REQUEST  a fresh ephemeral X-Wing encapsulation key
  #   server -> client  TAG_REKEY_REPLY    the X-Wing ciphertext
  #   client -> server  TAG_REKEY_DONE     empty
  #
  # Each direction switches at its own point, with `Transport::Direction#rekey`:
  # the server's send key right after it wrote REPLY and the client's receive key
  # right after it opened REPLY; the client's send key right after it wrote DONE
  # and the server's receive key right after it opened DONE. A record in flight
  # is thus always opened with the key it was sealed with. Writers switch while
  # holding the lock that orders their writes, so no record can slip in between.
  #
  # A fiber that reads the socket must never wait for a write: the peer may not
  # be reading, with both directions full. The readers here only compute, and
  # the write (and with it the switch of the send key) is handed to a fiber of
  # its own. At most one exchange is in flight, so at most one such fiber lives,
  # and it ends when its write does, which closing the socket makes fail and the
  # session's end makes drop.
  module Rekey
    # The server refuses a request that comes sooner than this after the last.
    SERVER_MIN_GAP = 5.seconds

    # When a client starts an exchange: after `interval`, or after `bytes` of
    # records sent and received, whichever comes first since the last exchange,
    # and never sooner than `min_gap` after the last one finished. `check` is how
    # often the client looks. Specs shorten them; there is no command line option.
    record Policy,
      interval : Time::Span = 1.hour,
      bytes : UInt64 = 4_u64 << 30,
      min_gap : Time::Span = 10.seconds,
      check : Time::Span = 10.seconds

    # Where the records go. `send_rekey` seals and writes one padded record and,
    # while it still holds the lock that orders the writes of the session, runs
    # the block: that is where the sender switches its key. It returns whether
    # the record was written: a writer whose session has ended drops the record
    # instead, so that nothing trails the record the peer stops reading at.
    module Sink
      abstract def send_rekey(tag : UInt8, payload : Bytes, & : ->) : Bool
    end

    # What `RecordReader` hands the rekey records to. An error raised here ends
    # the session.
    module Handler
      abstract def handle(tag : UInt8, payload : Bytes) : Nil
    end

    def self.rekey_tag?(tag : UInt8) : Bool
      tag == Constants::TAG_REKEY_REQUEST || tag == Constants::TAG_REKEY_REPLY || tag == Constants::TAG_REKEY_DONE
    end

    # SHA-256(ek || ct): what both ends bind a key mix to.
    def self.binding(ek : Bytes, ct : Bytes) : Bytes
      raise Error.new("Rekey key has the wrong size") unless ek.size == Crypto::PQKey::PUBLIC_KEY_SIZE
      raise Error.new("Rekey ciphertext has the wrong size") unless ct.size == Crypto::PQKey::CIPHERTEXT_SIZE
      io = IO::Memory.new(ek.size + ct.size)
      io.write(ek)
      io.write(ct)
      Age::SHA256.digest(io.to_slice)
    end

    # The client's end: decides when to start, and finishes the exchange.
    class Client
      include Handler

      private enum Stage
        Idle
        # The request is on its way, the reply has not come.
        Requested
        # The reply has come; the done is on its way.
        Replied
      end

      @stage = Stage::Idle
      @ephemeral : Age::HPKE::XWingSuite::PrivateKey?
      @ek : Bytes?
      @stopped = false
      # How many exchanges this end has completed.
      getter exchanges = 0

      # `on_failure` is told about an error in the fibers this class starts; it
      # cannot be raised anywhere, and the session cannot go on after one that
      # is not an I/O error.
      def initialize(
        @transport : Transport::Session,
        @sink : Sink,
        @on_failure : Exception -> Nil,
        @policy : Policy = Policy.new,
        @clock : -> Time::Instant = -> { Time.instant },
      )
        @mutex = Mutex.new
        @last_done = @clock.call
        @baseline = @transport.traffic
      end

      # Whether an exchange should start now.
      def due? : Bool
        @mutex.synchronize { due_locked? }
      end

      # Starts an exchange if one is due, and returns whether it did. The only
      # caller is the timer, whose fiber may wait for the write.
      def request_if_due : Bool
        ek = @mutex.synchronize do
          return false unless due_locked?
          seed = Random::Secure.random_bytes(Crypto::PQKey::SECRET_KEY_SIZE)
          key = begin
            Crypto::PQKey.expand(seed)
          ensure
            Age::Secure.zeroize(seed)
          end
          @ephemeral = key
          @ek = key.public_key
          @stage = Stage::Requested
          key.public_key
        end
        if @sink.send_rekey(Constants::TAG_REKEY_REQUEST, ek) { }
          true
        else
          # The writer dropped the record because the session has ended. The
          # exchange did not start: give the ephemeral key back now instead of
          # holding it until the teardown's wipe.
          key = @mutex.synchronize do
            if @stage.requested?
              @stage = Stage::Idle
              taken = @ephemeral
              @ephemeral = nil
              @ek = nil
              taken
            end
          end
          key.try(&.wipe)
          false
        end
      end

      # One fiber that looks every `policy.check` and ends when `stop` is closed.
      def start(stop : Channel(Nil)) : Nil
        spawn do
          loop do
            select
            when stop.receive?
              break
            when timeout(@policy.check)
            end
            request_if_due
          end
        rescue ex
          @on_failure.call(ex) unless stopped?
        end
      end

      # The reply: finishes the key exchange, switches the receive key now and
      # hands the sending of DONE to a fiber of its own.
      def handle(tag : UInt8, payload : Bytes) : Nil
        raise Error.new("Unexpected rekey record") unless tag == Constants::TAG_REKEY_REPLY
        key, ek = @mutex.synchronize do
          pending = @ephemeral
          public_key = @ek
          raise Error.new("Unsolicited rekey reply") unless @stage.requested? && pending && public_key
          @stage = Stage::Replied
          @ephemeral = nil
          @ek = nil
          {pending, public_key}
        end

        secret = begin
          Crypto::PQKey.decap(key, payload)
        ensure
          key.wipe
        end
        begin
          binding = Rekey.binding(ek, payload)
          @transport.recv.rekey(secret, binding)
          send_secret = secret.dup
        ensure
          Age::Secure.zeroize(secret)
        end

        spawn do
          @sink.send_rekey(Constants::TAG_REKEY_DONE, Bytes.empty) do
            @transport.send.rekey(send_secret, binding)
            finish
          end
        rescue ex
          @on_failure.call(ex) unless stopped?
        ensure
          Age::Secure.zeroize(send_secret)
        end
      end

      # Ends the session's use of this: wipes a pending ephemeral key and keeps
      # the failure callback quiet from now on.
      def wipe : Nil
        key = @mutex.synchronize do
          @stopped = true
          taken = @ephemeral
          @ephemeral = nil
          @ek = nil
          taken
        end
        key.try(&.wipe)
      end

      private def stopped? : Bool
        @mutex.synchronize { @stopped }
      end

      # Callers hold the lock.
      private def due_locked? : Bool
        return false if @stopped || !@stage.idle?
        elapsed = @clock.call - @last_done
        return false if elapsed < @policy.min_gap
        elapsed >= @policy.interval || @transport.traffic &- @baseline >= @policy.bytes
      end

      # Called with the writer's lock held, right after the send key switched.
      private def finish : Nil
        @mutex.synchronize do
          @last_done = @clock.call
          @baseline = @transport.traffic
          @stage = Stage::Idle
          @exchanges += 1
        end
      end
    end

    # The server's end: answers requests, within limits.
    class Server
      include Handler

      @in_flight = false
      @replying = false
      # How many exchanges this end has completed.
      getter exchanges = 0
      @last_request : Time::Instant?
      @secret : Bytes?
      @binding : Bytes?

      def initialize(
        @transport : Transport::Session,
        @sink : Sink,
        @on_failure : Exception -> Nil,
        @min_gap : Time::Span = SERVER_MIN_GAP,
        @clock : -> Time::Instant = -> { Time.instant },
      )
        @mutex = Mutex.new
        @stopped = false
      end

      def handle(tag : UInt8, payload : Bytes) : Nil
        case tag
        when Constants::TAG_REKEY_REQUEST
          request(payload)
        when Constants::TAG_REKEY_DONE
          done(payload)
        else
          raise Error.new("Unexpected rekey record")
        end
      end

      # Wipes what is waiting for a done, and cancels a reply that has not
      # been written yet. Call it when the session is over.
      def wipe : Nil
        @mutex.synchronize do
          @stopped = true
          @secret.try { |secret| Age::Secure.zeroize(secret) }
          @secret = nil
          @binding = nil
        end
      end

      # Every check comes before the expensive part, so a peer cannot make the
      # server do more than one exchange per `min_gap`. The encapsulation and
      # the storing of its secret are one acquisition, so a `wipe` that runs in
      # between cannot miss the copy, and a request that arrives after one is
      # dropped rather than kept past it.
      private def request(ek : Bytes) : Nil
        raise Error.new("Rekey request has the wrong size") unless ek.size == Crypto::PQKey::PUBLIC_KEY_SIZE
        now = @clock.call
        secret, ct, binding = @mutex.synchronize do
          raise Error.new("Rekey request while an exchange is in flight") if @in_flight || @replying
          if last = @last_request
            raise Error.new("Rekey request too soon after the last") if now - last < @min_gap
          end
          return if @stopped
          @last_request = now
          @in_flight = true
          @replying = true
          secret, ct = Crypto::PQKey.encap(ek)
          bound = Rekey.binding(ek, ct)
          @secret = secret.dup
          @binding = bound
          {secret, ct, bound}
        end

        spawn do
          # A reply for a session that is already over is dropped, not
          # written: the client stops reading at the session end, and a
          # record it does not read makes its close reset the connection.
          # The sink refuses one after the end too, under the lock that
          # orders the writes; this keeps a wiped server off the socket
          # while the end is still on its way out.
          @sink.send_rekey(Constants::TAG_REKEY_REPLY, ct) { @transport.send.rekey(secret, binding) } unless stopped?
        rescue ex
          @on_failure.call(ex) unless stopped?
        ensure
          Age::Secure.zeroize(secret)
          @mutex.synchronize { @replying = false }
        end
      end

      # The done opens the client's new send key, which is this end's receive
      # key. It needs no wait for the reply fiber: the two directions use copies
      # of the secret and do not depend on each other.
      private def done(payload : Bytes) : Nil
        raise Error.new("Rekey done is not empty") unless payload.empty?
        secret, binding = @mutex.synchronize do
          kept = @secret
          bound = @binding
          raise Error.new("Rekey done without a request") unless @in_flight && kept && bound
          @in_flight = false
          @secret = nil
          @binding = nil
          @exchanges += 1
          {kept, bound}
        end
        begin
          @transport.recv.rekey(secret, binding)
        ensure
          Age::Secure.zeroize(secret)
        end
      end

      private def stopped? : Bool
        @mutex.synchronize { @stopped }
      end
    end
  end
end
