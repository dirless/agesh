module AgeSh
  module Server
    # The accounts and groups the local files name, read by this process itself
    # and never through the name service. Two uses, both about a directory
    # service (LDAP, SSSD) that hangs:
    #
    # - `Passwd#entry?`, `#local?` and `#matches?` pick the lane a lookup takes
    #   in `Blocking::Pool`: local accounts may use the reserved helpers, and
    #   the entry's uid is the account they are charged to. They only choose
    #   the lane. The account record still comes from getpwnam_r, so who may
    #   log in is decided exactly as before.
    # - `Groups#groups_for` is the fallback list of a session whose
    #   getgrouplist call could not finish (see `UserSession::GroupList`).
    #
    # Both parse leniently (a line they do not understand is skipped), read at
    # most MAX_BYTES, insist on a regular file, and treat a file that is
    # missing, unreadable or too large as empty: nobody is local, no group
    # lists. Neither raises. The parsed table is kept until stat says the file
    # changed (modification time to the nanosecond, size or inode).
    #
    # The files are assumed to be on the local filesystem. `Cached#current`
    # stats and reads them directly on the caller's thread, the Crystal
    # scheduler thread included, rather than through `Server::Blocking`:
    # readers run on helper threads too, and dispatching a helper-thread
    # caller back into the same bounded pool would nest pool waits and could
    # exhaust it. A hung `/etc` mount is therefore a host precondition that
    # can stall the server, not something a peer can trigger (see the threat
    # model in SECURITY.md).
    module LocalAccounts
      PASSWD_PATH = "/etc/passwd"
      GROUP_PATH  = "/etc/group"

      # Real files have a few hundred lines; a larger one is not read.
      MAX_BYTES = 4 * 1024 * 1024

      # Reads attempted when the file keeps changing under a parse.
      MAX_READ_ATTEMPTS = 3

      # What a file looked like when it was parsed.
      private record Stamp, seconds : Int64, nanoseconds : Int64, size : Int64, inode : UInt64

      # A file parsed into `T`, re-read only when it changed. The cache is one
      # immutable record swapped whole, so a reader never sees half of an
      # update: lookups can run on `Blocking` helper threads, and a
      # multi-threaded build must not race the fields of a partial state.
      abstract class Cached(T)
        # What the file looked like when it was last parsed. `stamp` is nil
        # and `usable` false when no file could be read.
        private record State(T), stamp : Stamp?, value : T, usable : Bool

        @state : State(T)

        getter path : String

        def initialize(@path : String)
          @state = State(T).new(nil, empty, false)
        end

        abstract def empty : T
        abstract def parse(text : String) : T

        # The parsed file, or the empty value when there is none to be had.
        protected def current : T
          state = @state
          info = uninitialized LibC::Stat
          if LibC.stat(@path, pointerof(info)) != 0
            # Keep the already-cleared state so a missing file does not
            # rebuild an empty value on every lookup.
            if state.stamp || state.usable
              state = State(T).new(nil, empty, false)
              @state = state
            end
            return state.value
          end
          stamp = stamp_of(info)
          return state.value if state.stamp == stamp

          # A file rewritten between the stat and the read would otherwise be
          # parsed half-new and half-old. Re-stat after the read and try again
          # while the file keeps moving; a torn parse is never cached.
          MAX_READ_ATTEMPTS.times do
            text = read
            after = uninitialized LibC::Stat
            if LibC.stat(@path, pointerof(after)) == 0 && stamp_of(after) == stamp
              fresh = State(T).new(stamp, text ? parse(text) : empty, !text.nil?)
              @state = fresh
              return fresh.value
            end
          end
          state.value
        end

        # One consistent look at the cache, for callers that need the value
        # and whether it is usable together.
        protected def state : State(T)
          current
          @state
        end

        # The file's text, or nil when it is not a small regular file. The open
        # does not block on a FIFO, and the size is checked on the descriptor
        # that is read, not on the path.
        private def read : String?
          fd = LibC.open(@path, LibC::O_RDONLY | LibC::O_CLOEXEC | LibC::O_NONBLOCK)
          return if fd < 0
          begin
            info = uninitialized LibC::Stat
            return if LibC.fstat(fd, pointerof(info)) != 0
            return unless (info.st_mode & LibC::S_IFMT) == LibC::S_IFREG
            return if info.st_size > MAX_BYTES

            buffer = IO::Memory.new
            chunk = Bytes.new(8192)
            loop do
              count = LibC.read(fd, chunk, chunk.size)
              return if count < 0
              break if count == 0
              buffer.write(chunk[0, count])
              # The file grew after stat: refuse it like a large one.
              return if buffer.size > MAX_BYTES
            end
            String.new(buffer.to_slice)
          ensure
            LibC.close(fd)
          end
        end

        private def stamp_of(info : LibC::Stat) : Stamp
          changed = {% if flag?(:darwin) %} info.st_mtimespec {% else %} info.st_mtim {% end %}
          Stamp.new(changed.tv_sec.to_i64, changed.tv_nsec.to_i64, info.st_size.to_i64, info.st_ino.to_u64)
        end
      end

      record Entry, uid : UInt32, gid : UInt32

      # passwd(5): name:password:uid:gid:gecos:home:shell.
      class Passwd < Cached(Hash(String, Entry))
        def initialize(path : String = PASSWD_PATH)
          super(path)
        end

        def empty : Hash(String, Entry)
          {} of String => Entry
        end

        # Comments, blank lines, NIS "+" and "-" entries and lines that do not
        # have seven fields with a numeric uid and gid are skipped. The first
        # line for a name wins, as in glibc's files module.
        def parse(text : String) : Hash(String, Entry)
          table = empty
          text.each_line do |line|
            next if line.empty? || line.starts_with?('#') || line.starts_with?('+') || line.starts_with?('-')
            fields = line.split(':')
            next if fields.size < 7 || fields[0].empty?
            uid = fields[2].to_u32?(whitespace: false)
            gid = fields[3].to_u32?(whitespace: false)
            next unless uid && gid
            table[fields[0]] ||= Entry.new(uid, gid)
          end
          table
        end

        # Whether the file has an entry for exactly this name.
        def local?(name : String) : Bool
          current.has_key?(name)
        end

        # The entry the file names for exactly this name, or nil. The lane a
        # lookup for this name takes, and the account its helpers are charged
        # to, come from this entry, not from the spelling alone.
        def entry?(name : String) : Entry?
          current[name]?
        end

        # Whether the file has this name with this uid: what a record that came
        # from the name service has to agree with to count as local.
        def matches?(name : String, uid : Int) : Bool
          entry = current[name]?
          !entry.nil? && entry.uid == uid
        end

        # As above, and the primary group too.
        def matches?(name : String, uid : Int, gid : Int) : Bool
          entry = current[name]?
          !entry.nil? && entry.uid == uid && entry.gid == gid
        end
      end

      # group(5): name:password:gid:member,member,...
      class Groups < Cached(Hash(String, Array(UInt32)))
        # The parsed table holds the group ids by the member listed in them.
        def initialize(path : String = GROUP_PATH)
          super(path)
        end

        def empty : Hash(String, Array(UInt32))
          {} of String => Array(UInt32)
        end

        def parse(text : String) : Hash(String, Array(UInt32))
          members = empty
          text.each_line do |line|
            next if line.empty? || line.starts_with?('#') || line.starts_with?('+') || line.starts_with?('-')
            fields = line.split(':')
            next if fields.size < 4
            gid = fields[2].to_u32?(whitespace: false)
            next unless gid
            fields[3].split(',').each do |member|
              next if member.empty?
              list = (members[member] ||= [] of UInt32)
              list << gid unless list.includes?(gid)
            end
          end
          members
        end

        # `gid` (the account's primary group) and every group that lists `name`
        # as a member, by exact name. nil when the file cannot be used, which
        # tells "no such file" from "an account in no group". It can only name
        # fewer groups than a directory service would add.
        def groups_for(name : String, gid : Int) : Array(UInt32)?
          snapshot = state
          return unless snapshot.usable
          groups = [gid.to_u32]
          snapshot.value[name]?.try &.each { |id| groups << id unless groups.includes?(id) }
          groups
        end
      end

      @@passwd : Passwd? = nil
      @@groups : Groups? = nil

      # The tables for the real files, and the replacements a spec may put in
      # their place.
      def self.passwd : Passwd
        @@passwd ||= Passwd.new
      end

      def self.passwd=(table : Passwd) : Passwd
        @@passwd = table
      end

      def self.groups : Groups
        @@groups ||= Groups.new
      end

      def self.groups=(table : Groups) : Groups
        @@groups = table
      end
    end
  end
end
