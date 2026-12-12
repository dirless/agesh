# Login accounting (utmp and wtmp), so `who`, `w` and `last` see PTY sessions.
# Only glibc on x86_64 is supported, where struct utmpx has the layout declared
# below; musl's utmpx functions are stubs, and other platforms do without.
{% if flag?(:linux) && flag?(:gnu) && flag?(:x86_64) %}
  lib LibC
    # struct utmpx from <bits/utmpx.h> (glibc, x86_64: __WORDSIZE_TIME64_COMPAT32),
    # 384 bytes.
    struct Utmpx
      ut_type : Short
      ut_pid : Int
      ut_line : StaticArray(UInt8, 32)
      ut_id : StaticArray(UInt8, 4)
      ut_user : StaticArray(UInt8, 32)
      ut_host : StaticArray(UInt8, 256)
      ut_exit_termination : Short
      ut_exit_exit : Short
      ut_session : Int32
      ut_tv_sec : Int32
      ut_tv_usec : Int32
      ut_addr_v6 : StaticArray(Int32, 4)
      reserved : StaticArray(UInt8, 20)
    end

    fun setutxent
    fun endutxent
    fun pututxline(entry : Utmpx*) : Utmpx*
    fun utmpxname(file : Char*) : Int
    fun updwtmpx(file : Char*, entry : Utmpx*)
  end
{% end %}

module AgeSh
  module Server
    module Utmp
      USER_PROCESS = 7_i16
      DEAD_PROCESS = 8_i16

      DEFAULT_WTMP = "/var/log/wtmp"

      SUPPORTED = {{ flag?(:linux) && flag?(:gnu) && flag?(:x86_64) }}

      # What a session start recorded, so its end can name the same entry.
      record Accounting, line : String, id : String, pid : Int32, user : String, host : String

      # Records a PTY session if the server is root, the only user who may write
      # utmp. Never raises: accounting is not worth a session. `utmp_path` and
      # `wtmp_path` are for specs; nil means the system's own.
      def self.session_start(slave_path : String, pid : Int32, user : String, peer : String,
                             utmp_path : String? = nil, wtmp_path : String = DEFAULT_WTMP,
                             force : Bool = false) : Accounting?
        return unless SUPPORTED && (force || LibC.geteuid == 0)
        accounting = Accounting.new(line_of(slave_path), id_of(slave_path), pid, user, host_of(peer))
        write(accounting, USER_PROCESS, utmp_path, wtmp_path)
        accounting
      rescue ex
        Logger.debug("utmp: cannot record session start: #{Sanitize.text(ex.message || "")}")
        nil
      end

      def self.session_end(accounting : Accounting?, utmp_path : String? = nil,
                           wtmp_path : String = DEFAULT_WTMP) : Nil
        return unless accounting
        write(accounting, DEAD_PROCESS, utmp_path, wtmp_path)
      rescue ex
        Logger.debug("utmp: cannot record session end: #{Sanitize.text(ex.message || "")}")
      end

      # "/dev/pts/3" is "pts/3".
      def self.line_of(slave_path : String) : String
        slave_path.lchop("/dev/")
      end

      # sshd's choice: the last four characters of the line.
      def self.id_of(slave_path : String) : String
        line = line_of(slave_path)
        line.size > 4 ? line[-4..] : line
      end

      # The peer without its port: "1.2.3.4:5" and "[::1]:5" name the host.
      def self.host_of(peer : String) : String
        host, separator, port = peer.rpartition(':')
        return peer if separator.empty? || port.empty? || !port.each_char.all?(&.ascii_number?)
        host.lchop('[').rchop(']')
      end

      {% if flag?(:linux) && flag?(:gnu) && flag?(:x86_64) %}
        # Pure: builds the record and touches no file.
        def self.build_record(accounting : Accounting, type : Int16, time : Time = Time.utc) : LibC::Utmpx
          entry = LibC::Utmpx.new
          entry.ut_type = type.to_i16
          entry.ut_pid = accounting.pid
          copy(pointerof(entry.@ut_line).as(UInt8*), 32, accounting.line)
          copy(pointerof(entry.@ut_id).as(UInt8*), 4, accounting.id)
          copy(pointerof(entry.@ut_user).as(UInt8*), 32, accounting.user)
          copy(pointerof(entry.@ut_host).as(UInt8*), 256, accounting.host)
          entry.ut_tv_sec = time.to_unix.to_i32
          entry.ut_tv_usec = (time.nanosecond // 1000).to_i32
          entry
        end

        # Copies up to size bytes, leaving the rest zero. The text of ut_line and
        # ut_id need not be NUL-terminated, the others are kept so.
        private def self.copy(target : UInt8*, size : Int32, text : String) : Nil
          bytes = text.to_slice
          count = Math.min(bytes.size, size)
          count = size - 1 if size > 4 && count == size
          bytes[0, count].copy_to(target, count)
        end

        private def self.write(accounting : Accounting, type : Int16, utmp_path : String?, wtmp_path : String) : Nil
          entry = build_record(accounting, type)
          if utmp_path
            LibC.utmpxname(utmp_path)
          end
          LibC.setutxent
          begin
            raise "pututxline failed" if LibC.pututxline(pointerof(entry)).null?
          ensure
            LibC.endutxent
          end
          LibC.updwtmpx(wtmp_path, pointerof(entry))
        end
      {% else %}
        private def self.write(accounting : Accounting, type : Int16, utmp_path : String?, wtmp_path : String) : Nil
        end
      {% end %}
    end
  end
end
