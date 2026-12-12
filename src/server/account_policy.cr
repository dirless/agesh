{% if flag?(:linux) %}
  lib LibC
    # struct spwd from <shadow.h>, the same layout in glibc and musl.
    struct Spwd
      sp_namp : Char*
      sp_pwdp : Char*
      sp_lstchg : Long
      sp_min : Long
      sp_max : Long
      sp_warn : Long
      sp_inact : Long
      sp_expire : Long
      sp_flag : ULong
    end

    fun getspnam_r(name : Char*, spbuf : Spwd*, buf : Char*, buflen : SizeT, spbufp : Spwd**) : Int
  end
{% end %}

module AgeSh
  module Server
    # Whether an authenticated account may have a session at all. A command is
    # exec'd without the account's shell, so a shell that refuses logins has to
    # be honoured here. Runs in the server, before anything is forked.
    module AccountPolicy
      SHELL_REFUSAL   = "Login refused: the account's shell does not permit sessions"
      EXPIRY_REFUSAL  = "Login refused: the account has expired"
      UNKNOWN_REFUSAL = "Login refused: the account's expiry could not be checked"

      # Matched by name, wherever they are installed. /etc/shells is not
      # consulted: sshd does not either, and it would lock out working accounts
      # whose shell was never listed there.
      REFUSING_SHELLS = %w[nologin false]

      SECONDS_PER_DAY = 86_400

      # The reason to give the client, or nil when the session may start.
      def self.refusal(user_info : UserInfo) : String?
        # An empty shell field is nil here and means /bin/sh, as in passwd(5).
        shell = user_info.shell
        return SHELL_REFUSAL if shell && REFUSING_SHELLS.includes?(File.basename(shell))

        expiry_refusal(user_info.username)
      end

      # `expire_day` is shadow(5)'s day number since the epoch, -1 when unset.
      # The account is expired from that day on, as pam_unix has it.
      def self.expired?(expire_day : Int, today : Int) : Bool
        expire_day >= 0 && today >= expire_day
      end

      {% if flag?(:linux) %}
        private def self.expiry_refusal(username : String) : String?
          entry = uninitialized LibC::Spwd
          result = Pointer(LibC::Spwd).null
          buffer = Bytes.new(UserInfo::PASSWD_BUFFER_SIZE)
          error = LibC.getspnam_r(username, pointerof(entry), buffer.to_unsafe, buffer.size, pointerof(result))

          unless result.null?
            today = Time.utc.to_unix // SECONDS_PER_DAY
            return expired?(entry.sp_expire, today) ? EXPIRY_REFUSAL : nil
          end

          # No shadow entry: there is no expiry to enforce.
          return if {0, Errno::ENOENT.value, Errno::ESRCH.value}.includes?(error)
          # Only root can read /etc/shadow. A server without it can only start
          # sessions as itself, so it carries on; root refuses when libc reports
          # the failure (some NSS setups report "no entry" instead).
          return if LibC.geteuid != 0

          Logger.error("Cannot read the shadow entry for user=#{Sanitize.text(username)}: #{Errno.new(error)}")
          UNKNOWN_REFUSAL
        end
      {% else %}
        # The BSDs and macOS keep the expiry elsewhere; it is not checked there.
        private def self.expiry_refusal(username : String) : String?
        end
      {% end %}
    end
  end
end
