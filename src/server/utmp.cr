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
      ut_tv_sec : UInt32
      ut_tv_usec : Int32
      ut_addr_v6 : StaticArray(Int32, 4)
      reserved : StaticArray(UInt8, 20)
    end

    # struct flock from <bits/fcntl.h> (x86_64, 64-bit offsets).
    struct UtmpFlock
      l_type : Short
      l_whence : Short
      l_start : Int64
      l_len : Int64
      l_pid : Int
    end

    # A lock that belongs to the open file, so closing another descriptor of the
    # same file does not drop it. It conflicts with glibc's own utmp locks.
    F_OFD_SETLK =    37
    F_WRLCK     = 1_i16

    fun pread(fd : Int, buf : Void*, count : SizeT, offset : Int64) : SSizeT
    fun pwrite(fd : Int, buf : Void*, count : SizeT, offset : Int64) : SSizeT
  end
{% end %}

module AgeSh
  module Server
    # The files are written here rather than through pututxline and updwtmpx.
    # Those wait up to ten seconds for a lock that any user who can read the
    # file can hold, and they block the thread meanwhile: one local user could
    # freeze every session at each login. Here the lock is only ever tried, and
    # the wait between tries is the waiting session's own.
    module Utmp
      USER_PROCESS = 7_i16
      DEAD_PROCESS = 8_i16

      DEFAULT_UTMP = "/var/run/utmp"
      DEFAULT_WTMP = "/var/log/wtmp"

      LOCK_TRIES = 10
      LOCK_WAIT  = 20.milliseconds

      SUPPORTED = {{ flag?(:linux) && flag?(:gnu) && flag?(:x86_64) }}

      # What a session start recorded, so its end can name the same entry.
      record Accounting, line : String, id : String, pid : Int32, user : String, host : String

      # Records a PTY session if the server is root, the only user who may write
      # utmp. Never raises: accounting is not worth a session. `utmp_path` and
      # `wtmp_path` are for specs.
      def self.session_start(slave_path : String, pid : Int32, user : String, peer : String,
                             utmp_path : String = DEFAULT_UTMP, wtmp_path : String = DEFAULT_WTMP,
                             force : Bool = false) : Accounting?
        return unless SUPPORTED && (force || LibC.geteuid == 0)
        accounting = Accounting.new(line_of(slave_path), id_of(slave_path), pid, user, host_of(peer))
        write(accounting, USER_PROCESS, utmp_path, wtmp_path)
        accounting
      rescue ex
        Logger.debug("utmp: cannot record session start: #{Sanitize.text(ex.message || "")}")
        nil
      end

      def self.session_end(accounting : Accounting?, utmp_path : String = DEFAULT_UTMP,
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
          # A DEAD_PROCESS record names the line, id and pid only: an entry
          # that has ended does not keep naming the account and the peer.
          if type != DEAD_PROCESS
            copy(pointerof(entry.@ut_user).as(UInt8*), 32, accounting.user)
            copy(pointerof(entry.@ut_host).as(UInt8*), 256, accounting.host)
          end
          # The compat32 layout keeps ut_tv_sec at 32 bits, as glibc's own
          # writes do: past 2038 the seconds wrap rather than the record
          # being dropped by a conversion that would raise.
          entry.ut_tv_sec = (time.to_unix & 0xFFFF_FFFF_i64).to_u32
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

        private RECORD_SIZE = sizeof(LibC::Utmpx)

        # The record types that describe a terminal line, INIT_PROCESS to
        # DEAD_PROCESS: the ones a new record for the same id replaces.
        private LINE_TYPES = 5_i16..8_i16

        private def self.write(accounting : Accounting, type : Int16, utmp_path : String, wtmp_path : String) : Nil
          entry = build_record(accounting, type)
          bytes = Bytes.new(pointerof(entry).as(UInt8*), RECORD_SIZE)

          # utmp is updated in place, so without the lock it is left alone.
          with_file(utmp_path, LibC::O_RDWR) do |fd|
            if lock(fd)
              store(fd, bytes, slot_for(fd, entry.ut_id))
            else
              Logger.warn("utmp: #{utmp_path} is locked by another process; session not recorded in it")
            end
          end

          # wtmp only grows and O_APPEND places the record, so a lock somebody
          # holds on to does not keep a login out of it.
          with_file(wtmp_path, LibC::O_WRONLY | LibC::O_APPEND) do |fd|
            lock(fd)
            store(fd, bytes, nil)
          end
        end

        # Raw descriptors: opening through File may move the running fiber to
        # another thread, and session children die with the thread that forked
        # them (PR_SET_PDEATHSIG). A file that is not there is not created,
        # which is how accounting is turned off.
        private def self.with_file(path : String, flags : Int32, & : Int32 ->) : Nil
          fd = LibC.open(path, flags | LibC::O_NOFOLLOW | LibC::O_NONBLOCK | LibC::O_NOCTTY | LibC::O_CLOEXEC)
          return if fd < 0
          unless trusted_target?(fd)
            LibC.close(fd)
            Logger.warn("utmp: refusing to write to #{path}: not a regular file owned by root or this server")
            return
          end
          begin
            yield fd
          ensure
            LibC.close(fd)
          end
        end

        # The path can sit in a directory another local user can write to, so
        # it may hold a planted file: the descriptor must be a regular file
        # owned by the uid that writes, or by root, before anything goes
        # through it.
        private def self.trusted_target?(fd : Int32) : Bool
          stat = uninitialized LibC::Stat
          return false unless LibC.fstat(fd, pointerof(stat)) == 0
          return false unless (stat.st_mode & LibC::S_IFMT) == LibC::S_IFREG
          return true if stat.st_uid == 0
          stat.st_uid.to_i64 == LibC.geteuid.to_i64
        end

        private def self.lock(fd : Int32) : Bool
          LOCK_TRIES.times do |attempt|
            sleep LOCK_WAIT if attempt > 0
            request = LibC::UtmpFlock.new(l_type: LibC::F_WRLCK)
            return true if LibC.fcntl(fd, LibC::F_OFD_SETLK, pointerof(request)) == 0
          end
          false
        end

        # The offset of the record for `id`, or of the end of the file.
        private def self.slot_for(fd : Int32, id : StaticArray(UInt8, 4)) : Int64
          offset = 0_i64
          record = uninitialized LibC::Utmpx
          while LibC.pread(fd, pointerof(record), RECORD_SIZE, offset) == RECORD_SIZE
            break if LINE_TYPES.includes?(record.ut_type) && record.ut_id == id
            offset += RECORD_SIZE
          end
          offset
        end

        # Writes at `offset`, or where O_APPEND puts it.
        private def self.store(fd : Int32, bytes : Bytes, offset : Int64?) : Nil
          written = offset ? LibC.pwrite(fd, bytes, bytes.size, offset) : LibC.write(fd, bytes, bytes.size)
          raise "short write: #{Errno.value}" unless written == bytes.size
        end
      {% else %}
        private def self.write(accounting : Accounting, type : Int16, utmp_path : String, wtmp_path : String) : Nil
        end
      {% end %}
    end
  end
end
