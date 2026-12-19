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

require "system/group"

module AgeSh
  module Server
    # Which accounts the operator lets log in, as sshd's AllowUsers, AllowGroups,
    # DenyUsers, DenyGroups and PermitRootLogin do. Deny lists win; when an allow
    # list is set, the account has to match one of them. A group matches by the
    # account's primary or any supplementary group, by name. Entries are exact
    # names: there are no patterns.
    struct AccessPolicy
      REFUSAL = "Login refused: access denied by server policy"

      getter allow_users : Array(String)
      getter allow_groups : Array(String)
      getter deny_users : Array(String)
      getter deny_groups : Array(String)
      getter? permit_root : Bool

      def initialize(
        @allow_users : Array(String) = [] of String,
        @allow_groups : Array(String) = [] of String,
        @deny_users : Array(String) = [] of String,
        @deny_groups : Array(String) = [] of String,
        @permit_root : Bool = true,
      )
      end

      # Whether any rule is set, so a server without rules never resolves groups.
      def restricts? : Bool
        !(@allow_users.empty? && @allow_groups.empty? && @deny_users.empty? &&
          @deny_groups.empty? && @permit_root)
      end

      # The reason for the server's log when `user_info` may not log in, or nil.
      # The block resolves the account's groups, and is only called when a group
      # list needs them. It returns nil when it could not: then a deny list
      # cannot be checked, so the login is refused rather than let through.
      def denial(user_info : UserInfo, & : -> Array(String)?) : String?
        name = user_info.username
        return "root login is disabled" if !@permit_root && user_info.uid == 0
        return "user is in DenyUsers" if @deny_users.includes?(name)

        groups = (@deny_groups.empty? && @allow_groups.empty?) ? [] of String : yield
        if groups.nil?
          return "the account's groups could not be resolved, so DenyGroups cannot be checked" unless @deny_groups.empty?
          groups = [] of String
        end
        if group = groups.find { |candidate| @deny_groups.includes?(candidate) }
          return "group #{group} is in DenyGroups"
        end
        return if allowed?(name, groups)
        "user is not in AllowUsers or AllowGroups"
      end

      private def allowed?(name : String, groups : Array(String)) : Bool
        return true if @allow_users.empty? && @allow_groups.empty?
        @allow_users.includes?(name) || groups.any? { |candidate| @allow_groups.includes?(candidate) }
      end

      # The names of the account's primary and supplementary groups. A group id
      # without a name is skipped. nil when the list cannot be resolved.
      def self.group_names(user_info : UserInfo) : Array(String)?
        ids = UserSession::GroupList.resolve(user_info).try(&.to_a)
        return unless ids
        ids << user_info.gid unless ids.includes?(user_info.gid)
        ids.compact_map { |id| System::Group.find_by?(id: id.to_s).try(&.name) }
      end
    end

    # Whether an authenticated account may have a session at all. A command is
    # exec'd without the account's shell, so a shell that refuses logins has to
    # be honoured here. Runs in the server, before anything is forked.
    module AccountPolicy
      # As in sshd, while this file exists only root may have a session.
      NOLOGIN_PATH = "/etc/nologin"

      NOLOGIN_REFUSAL = "Login refused: logins are currently disabled"
      SHELL_REFUSAL   = "Login refused: the account's shell does not permit sessions"
      EXPIRY_REFUSAL  = "Login refused: the account has expired"
      UNKNOWN_REFUSAL = "Login refused: the account's expiry could not be checked"

      # Matched by name, wherever they are installed. /etc/shells is not
      # consulted: sshd does not either, and it would lock out working accounts
      # whose shell was never listed there.
      REFUSING_SHELLS = %w[nologin false]

      COMMAND_REFUSAL = "Command refused: the account's shell is not known to be unrestricted"

      # The shells whose accounts may run commands. A command is exec'd without
      # the shell, so a shell that limits what its user can do (rbash, rksh,
      # git-shell, a menu) would be bypassed: anything not named here is refused.
      UNRESTRICTED_SHELLS = %w[sh ash bash dash zsh ksh ksh93 mksh fish csh tcsh]

      # Names a shell above may resolve to through symlinks without being a
      # shell anyone would put in passwd: Debian's alternatives for csh and ksh.
      SHELL_TARGETS = %w[bsd-csh ksh2020]

      # Alpine and other busybox systems link these to the busybox binary.
      BUSYBOX_SHELLS = %w[sh ash]

      SECONDS_PER_DAY = 86_400

      # The reason to give the client, or nil when the session may start.
      # `command` asks for a command session, which needs a shell known to be
      # unrestricted; in a shell session the shell itself does the restricting.
      def self.refusal(user_info : UserInfo, command : Bool = false,
                       nologin_path : String = NOLOGIN_PATH) : String?
        return NOLOGIN_REFUSAL if user_info.uid != 0 && File.exists?(nologin_path)

        # An empty shell field is nil here and means /bin/sh, as in passwd(5).
        shell = user_info.shell
        return SHELL_REFUSAL if shell && REFUSING_SHELLS.includes?(File.basename(shell))

        return COMMAND_REFUSAL if command && !unrestricted_shell?(shell || "/bin/sh")

        expiry_refusal(user_info.username)
      end

      # The configured name and the name of the file it resolves to must both be
      # known: the first refuses `rbash`, a link to bash, and the second a link
      # named `sh` that leads to a menu. A path that cannot be resolved is not
      # known to be anything.
      def self.unrestricted_shell?(shell : String) : Bool
        return false unless shell.starts_with?('/')

        name = File.basename(shell)
        return false unless UNRESTRICTED_SHELLS.includes?(name)

        target = File.basename(File.realpath(shell))
        UNRESTRICTED_SHELLS.includes?(target) || SHELL_TARGETS.includes?(target) ||
          (target == "busybox" && BUSYBOX_SHELLS.includes?(name))
      rescue File::Error
        false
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
