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
      getter? permit_locked : Bool

      def initialize(
        @allow_users : Array(String) = [] of String,
        @allow_groups : Array(String) = [] of String,
        @deny_users : Array(String) = [] of String,
        @deny_groups : Array(String) = [] of String,
        @permit_root : Bool = true,
        @permit_locked : Bool = true,
      )
      end

      # Whether any rule is set, so a server without rules never resolves groups.
      def restricts? : Bool
        !(@allow_users.empty? && @allow_groups.empty? && @deny_users.empty? &&
          @deny_groups.empty? && @permit_root && @permit_locked)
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
      #
      # Both lookups can block on the name service, so they run on helper
      # threads (`Server::Blocking`); one that fails or times out is nil too.
      #
      # This is deliberately the strict list: `GroupList.resolve`, never
      # `GroupList.resolve_for_session`, which falls back to the local group
      # file for a local account. That list can be shorter than the directory's,
      # and a DenyGroups entry or an AllowGroups match could then be missed, so
      # the policy stays fail-closed: while the directory hangs, a login that
      # needs a group check is refused.
      def self.group_names(user_info : UserInfo, closed : Proc(Bool) = Blocking::NEVER_CLOSED,
                           pool : Blocking::Pool = Blocking.pool) : Array(String)?
        ids = UserSession::GroupList.resolve(user_info, closed, pool).try(&.to_a)
        return unless ids
        ids << user_info.gid unless ids.includes?(user_info.gid)

        input = Bytes.new(ids.size * 4)
        ids.each_with_index { |id, index| input.to_unsafe.as(UInt32*)[index] = id.to_u32! }
        local = LocalAccounts.passwd.matches?(user_info.username, user_info.uid)
        outcome = pool.call("uid:#{user_info.uid}", Blocking::GROUP_NAMES, input, closed: closed, local: local, subject: user_info.uid.to_s)
        begin
          Blocking.require_done(outcome, "group name lookup", user_info.username)
        rescue Blocking::Failure
          return
        end
        return unless outcome.status == 0

        names = String.new(outcome.data).split('\0')
        names.pop if names.last? == ""
        names
      end
    end

    # Whether an authenticated account may have a session at all. A command is
    # exec'd without the account's shell, so a shell that refuses logins has to
    # be honoured here. Runs in the server, before anything is forked.
    module AccountPolicy
      # The refusal lines written here are rate-limited per reason, like the
      # listener's: a key holder whose account is locked, expired or unreadable
      # can reconnect in a tight loop, and without this every connection would
      # log a line of its own. The keys are fixed forensic keys, one per
      # reason, so a flood of one kind cannot evict the lines of another.
      # `Connection` passes the server's own throttle; a caller without one
      # gets this one.
      REFUSAL_LOG = LogThrottle.new(60.seconds)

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
      # `permit_locked` false refuses an account whose shadow password starts
      # with "!" (`passwd -l`). `log` rate-limits the refusal lines, as in
      # `Connection`.
      def self.refusal(user_info : UserInfo, command : Bool = false,
                       nologin_path : String = NOLOGIN_PATH, permit_locked : Bool = true,
                       closed : Proc(Bool) = Blocking::NEVER_CLOSED,
                       pool : Blocking::Pool = Blocking.pool,
                       log : LogThrottle = REFUSAL_LOG) : String?
        # The nologin stat can block on a hung mount, so it runs on a helper
        # thread and gives up when the connection goes away, like the lookups
        # below. Root is the one account the nologin file does not bind.
        if user_info.uid != 0
          if reason = nologin_refusal(nologin_path, closed, pool)
            return reason
          end
        end

        # An empty shell field is nil here and means /bin/sh, as in passwd(5).
        shell = user_info.shell
        return SHELL_REFUSAL if shell && REFUSING_SHELLS.includes?(File.basename(shell))

        # Only whether the local files name the account: the lookups below
        # still ask the name service, this picks which helpers they may use.
        local = LocalAccounts.passwd.matches?(user_info.username, user_info.uid)
        if command && !unrestricted_shell?(shell || "/bin/sh", local, closed, pool, user_info.uid.to_s)
          return COMMAND_REFUSAL
        end

        shadow_refusal(user_info.username, permit_locked, user_info.uid, local, closed, pool, log: log)
      end

      # The nologin check is a stat of a file that can live on a mount that
      # hangs, so it runs on a helper thread like the other post-auth lookups,
      # and gives up when the connection goes away. Returns the refusal when the
      # session may not start, the file is there or its state could not be read,
      # and nil when the file is definitely not there or the connection is gone.
      private def self.nologin_refusal(nologin_path : String, closed : Proc(Bool),
                                       pool : Blocking::Pool) : String?
        outcome = pool.call("nologin:#{nologin_path}", Blocking::EXISTS, nologin_path.to_slice, closed: closed)
        # A connection that is gone has nothing to refuse; let the caller wind it down.
        return if outcome.result.cancelled?
        begin
          Blocking.require_done(outcome, "nologin check", nologin_path)
        rescue Blocking::Failure
          # The state could not be read, a hung mount or an exhausted pool.
          # Refuse, as every other policy check does when it cannot complete.
          return AccessPolicy::REFUSAL
        end
        # The stat settled. A stat that failed for a reason other than "not
        # there" leaves the state unknown, so refuse; the byte says there or not.
        return AccessPolicy::REFUSAL if outcome.status != 0
        return NOLOGIN_REFUSAL if outcome.data.size >= 1 && outcome.data[0] == 1_u8
        nil
      end

      # Writes a refusal line unless its fixed forensic key was logged within
      # the throttle's interval; the line that gets through says how many
      # similar ones were swallowed. `level` picks the log level, as in
      # `Logger`.
      private def self.log_refusal(log : LogThrottle, key : String, message : String, level : Symbol) : Nil
        return unless line = log.line(key, message, forensic: true)
        case level
        when :warn
          Logger.warn(line)
        when :error
          Logger.error(line)
        else
          Logger.info(line)
        end
      end

      # The configured name and the name of the file it resolves to must both be
      # known: the first refuses `rbash`, a link to bash, and the second a link
      # named `sh` that leads to a menu. A path that cannot be resolved is not
      # known to be anything.
      def self.unrestricted_shell?(shell : String, local : Bool = false,
                                   closed : Proc(Bool) = Blocking::NEVER_CLOSED,
                                   pool : Blocking::Pool = Blocking.pool,
                                   subject : String? = nil) : Bool
        return false unless shell.starts_with?('/')

        name = File.basename(shell)
        return false unless UNRESTRICTED_SHELLS.includes?(name)

        target = File.basename(real_path(shell, closed, pool, local, subject) || return false)
        UNRESTRICTED_SHELLS.includes?(target) || SHELL_TARGETS.includes?(target) ||
          (target == "busybox" && BUSYBOX_SHELLS.includes?(name))
      end

      # What `shell` resolves to, on a helper thread because it may lead through
      # a mount that hangs. nil when it cannot be resolved or in time.
      private def self.real_path(shell : String, closed : Proc(Bool) = Blocking::NEVER_CLOSED,
                                 pool : Blocking::Pool = Blocking.pool, local : Bool = false,
                                 subject : String? = nil) : String?
        outcome = pool.call("path:#{shell}", Blocking::REALPATH, shell.to_slice, closed: closed, local: local, subject: subject)
        begin
          Blocking.require_done(outcome, "resolution of the shell", shell)
        rescue Blocking::Failure
          return
        end
        outcome.status == 0 ? String.new(outcome.data) : nil
      end

      # `expire_day` is shadow(5)'s day number since the epoch, -1 when unset.
      # The account is expired from that day on, as pam_unix has it.
      def self.expired?(expire_day : Int, today : Int) : Bool
        expire_day >= 0 && today >= expire_day
      end

      # Stands for a locked password field ("!"): the helper that reads the
      # shadow entry only tells whether it was locked, never the field itself.
      LOCKED_MARK = Bytes[33]

      # Whether the server can read shadow(5) at all, which `--no-locked-logins`
      # needs: without it a locked account cannot be told from any other.
      SHADOW_SUPPORTED = {{ flag?(:linux) }}

      # A password field that starts with "!" is locked, by `passwd -l` or by
      # useradd, which makes key-only accounts that way. A lone "*" (no
      # password was ever set) is not locked, as in sshd. The field is the
      # password hash, so this takes bytes and never copies it into a String.
      def self.locked?(password : Bytes) : Bool
        password.size > 0 && password[0] == '!'.ord
      end

      # The decision on one shadow entry: the refusal for the client, or nil,
      # and the reason for the server's log where the refusal does not give it.
      def self.shadow_decision(password : Bytes, expire_day : Int, today : Int,
                               permit_locked : Bool) : {String?, String?}
        return {AccessPolicy::REFUSAL, "the account is locked (its shadow password starts with !)"} if !permit_locked && locked?(password)
        return {EXPIRY_REFUSAL, nil} if expired?(expire_day, today)
        {nil, nil}
      end

      {% if flag?(:linux) %}
        # The shadow entry is read once for the lock and the expiry, on a helper
        # thread: the lookup can block on the name service. The hash is wiped
        # there before the call ends and never reaches this thread; only whether
        # the password is locked and the expiry do.
        def self.shadow_refusal(username : String, permit_locked : Bool, uid : LibC::UidT, local : Bool,
                                closed : Proc(Bool) = Blocking::NEVER_CLOSED,
                                pool : Blocking::Pool = Blocking.pool, root : Bool = LibC.geteuid == 0,
                                log : LogThrottle = REFUSAL_LOG) : String?
          outcome = pool.call("uid:#{uid}", Blocking::SHADOW, username.to_slice, closed: closed, local: local, subject: uid.to_s)
          begin
            Blocking.require_done(outcome, "shadow lookup", username)
          rescue Blocking::Failure
            return permit_locked ? UNKNOWN_REFUSAL : AccessPolicy::REFUSAL
          end

          error = outcome.status
          if error == 0
            unless outcome.data.size >= 9
              log_refusal(log, "account-shadow-too-short", "The shadow entry for user=#{Sanitize.text(username)} came back too short to check (#{outcome.data.size} bytes)", :error)
              return permit_locked ? UNKNOWN_REFUSAL : AccessPolicy::REFUSAL
            end
            locked = outcome.data[8] == 1_u8
            expire_day = outcome.data.to_unsafe.as(Int64*).value
            today = Time.utc.to_unix // SECONDS_PER_DAY
            refusal, reason = shadow_decision(locked ? LOCKED_MARK : Bytes.empty, expire_day, today, permit_locked)
            if reason
              log_refusal(log, "account-locked", "Account refused for user=#{Sanitize.text(username)}: #{reason}", :warn)
            end
            return refusal
          end

          # Locked accounts are refused on the strength of this entry, so
          # when it is wanted for that, not being able to read it is a refusal.
          unless permit_locked
            log_refusal(log, "account-shadow-lock-unchecked", "Cannot read the shadow entry for user=#{Sanitize.text(username)}, so its lock cannot be checked: #{Errno.new(error)}", :error)
            return AccessPolicy::REFUSAL
          end

          # Only root can read /etc/shadow, and only a root server enforces the
          # expiry (PROTOCOL.md). A server that is not root cannot read the entry
          # for any account, so it has no expiry to enforce and carries on: it
          # can only start sessions as itself. A root server must enforce the
          # expiry, so an entry it cannot read is a refusal — including ENOENT or
          # ESRCH, which a degraded name service or an entry that transiently
          # disappeared also reports. An account expired with `chage -E 0` must
          # not slip in because its entry could not be read at that moment.
          return if !root

          log_refusal(log, "account-shadow-unreadable", "Cannot read the shadow entry for user=#{Sanitize.text(username)}: #{Errno.new(error)}", :error)
          UNKNOWN_REFUSAL
        end
      {% else %}
        # The BSDs and macOS keep the expiry elsewhere; it is not checked there.
        # `--no-locked-logins` is refused at startup here; if it got through,
        # refuse rather than let a locked account in. `pool` and `log` are
        # accepted for the shape of the Linux one and write nothing: there are
        # no refusal lines on this platform.
        private def self.shadow_refusal(username : String, permit_locked : Bool, uid : LibC::UidT, local : Bool,
                                        closed : Proc(Bool) = Blocking::NEVER_CLOSED,
                                        pool : Blocking::Pool = Blocking.pool,
                                        log : LogThrottle = REFUSAL_LOG) : String?
          AccessPolicy::REFUSAL unless permit_locked
        end
      {% end %}
    end
  end
end
