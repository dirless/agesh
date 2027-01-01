module AgeSh
  module Client
    # Dead-peer detection on the client's connection. A silently partitioned
    # peer (NAT timeout, cable pull, black-holed route) sends no FIN or RST, so
    # an idle session would sit forever: the tty stays raw and every keystroke
    # is pushed into the dead socket's send buffer until TCP retransmission
    # gives up, tens of minutes later. TCP keepalive turns that into a kernel
    # failure within tens of seconds, which the existing failure path reports:
    # the terminal is restored and the client exits non-zero. A live but idle
    # peer's kernel answers the probes, so it is never cut off.
    #
    # Tighter than the server's probes (Listener::KEEPALIVE_IDLE and friends,
    # two minutes): the client is the side holding the tty raw.
    module Keepalive
      # Seconds the connection must be idle before the first probe.
      KEEPALIVE_IDLE = 15

      # Seconds between probes once they start.
      KEEPALIVE_INTERVAL = 5

      # Unanswered probes before the kernel gives up on the peer.
      KEEPALIVE_COUNT = 3

      # Turns keepalive on `socket` and tunes the probes. SO_KEEPALIVE is
      # portable; the tuning is Linux's TCP_KEEPIDLE, TCP_KEEPINTVL and
      # TCP_KEEPCNT (macOS uses TCP_KEEPALIVE for the idle time). A platform
      # without them keeps the system default rather than failing the session,
      # so detection is slower there, but the connection still works.
      def self.apply(socket : TCPSocket) : Nil
        socket.keepalive = true
        begin
          socket.tcp_keepalive_idle = KEEPALIVE_IDLE
          socket.tcp_keepalive_interval = KEEPALIVE_INTERVAL
          socket.tcp_keepalive_count = KEEPALIVE_COUNT
        rescue ex : NotImplementedError | IO::Error
          Logger.debug("Could not tune TCP keepalive on the client socket: #{ex.message}")
        end
      end
    end
  end
end
