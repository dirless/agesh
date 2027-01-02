module AgeSh
  module Client
    # Pins the server host keys this client has seen ("trust on first use").
    #
    # A key is written the first time a server is reached, and any later
    # connection that presents a different key is refused. This is what stops an
    # active attacker from impersonating a server the client has already talked
    # to, which an unauthenticated key exchange cannot do on its own.
    class KnownHosts
      # A pin file that cannot be trusted, read or written, or that already pins
      # another key for the host being recorded.
      class Error < AgeSh::Error; end

      # A group or world writable file could be edited by another local user to
      # get their own key trusted, so it is refused instead of silently used.
      UNSAFE_MODE_BITS = 0o022

      # The file is created 0600 for the same reason the identity is: no other
      # local user should be able to rewrite which servers are trusted.
      FILE_MODE = 0o600
      DIR_MODE  = 0o700

      # A new pin file is built under a temporary name in the same directory and
      # renamed over the old one, so a reader never sees a half-written file.
      TEMP_PREFIX = ".known_hosts"

      # Writers hold an flock on this file next to the pin file. The pin file
      # itself cannot carry the lock, because each write replaces it.
      LOCK_SUFFIX = ".lock"

      # The first field of a pin, `host:port` or `[ipv6]:port`.
      LABEL = /\A(\[[^\]]+\]|[^\[\]:]+):\d+\z/

      # Some editors put this in front of the first line, which would otherwise
      # become part of its host name.
      BOM = "\uFEFF"

      # The same cap as the server's `authorized_keys`: a stale or generated
      # giant file costs a clean error, not a multi-gigabyte read on every
      # connection and every pin. A pin line is about 2 KiB, so this leaves
      # room for hundreds of hosts.
      MAX_FILE_BYTES = 256 * 1024

      getter path : String

      # `AGESH_KNOWN_HOSTS` overrides the default so both binaries (and tests)
      # can point at one file without a flag on every command line. The value is
      # expanded here, the single point both binaries read: `~` becomes the home
      # directory and a relative path resolves against the working directory, so
      # `agesh` and `age-cp` can never disagree about which file it is.
      def self.default_path : String
        if path = ENV["AGESH_KNOWN_HOSTS"]?
          return File.expand_path(path, home: true) unless path.empty?
        end
        File.expand_path(Constants::DEFAULT_KNOWN_HOSTS, home: true)
      end

      def initialize(@path : String)
      end

      # The pinned key for `host:port`, or nil when this host was never seen.
      #
      # A pin read from a file another local user could have written, or through
      # a link, is an `Error`: trusting it would defeat the pin entirely, so the
      # connection is refused instead. So is any line that is not a pin, a comment
      # or blank: skipping it could make a pinned host look new.
      def lookup(host : String, port : Int32) : String?
        return unless File.info?(@path, follow_symlinks: false)
        SafePath.check_directory(File.dirname(@path), "known_hosts directory")
        find_pin(read_verified, label_for(host, port))
      rescue ex : File::Error
        raise Error.new("cannot read known_hosts #{@path}: #{ex.message}")
      end

      # Records a new pin at the end of the file, creating it 0600 when needed.
      #
      # Another client may have pinned this host since `lookup` found nothing, so
      # the file is checked again under the lock. The same key leaves it as it
      # is; a different one is an `Error`, and the first pin stays.
      def record(host : String, port : Int32, public_key : String) : Nil
        label = label_for(host, port)
        check_label(label)

        dir = File.dirname(@path)
        Dir.mkdir_p(dir, mode: DIR_MODE) unless Dir.exists?(dir)
        SafePath.check_directory(dir, "known_hosts directory")

        with_lock do
          content = File.info?(@path, follow_symlinks: false) ? read_verified : ""
          if pinned = find_pin(content, label)
            next if pinned == public_key
            raise Error.new(
              "host key for #{label} does not match the one just pinned in known_hosts #{@path}; " \
              "another connection was given a different key, so this one is refused")
          end
          content += "\n" unless content.empty? || content.ends_with?('\n')
          updated = "#{content}#{label} #{public_key}\n"
          if updated.bytesize > MAX_FILE_BYTES
            raise Error.new(
              "recording #{label} would make known_hosts #{@path} larger than " \
              "#{MAX_FILE_BYTES} bytes; trim it before pinning another host")
          end
          write_atomically(dir, updated)
        end
      rescue ex : File::Error
        raise Error.new("cannot write known_hosts #{@path}: #{ex.message}")
      end

      # Serialises the read and the rename in `record`, so that two clients
      # pinning at once cannot each drop the other's pin. `lookup` needs no lock:
      # the rename already shows it a whole file. The lock file is left in place,
      # because removing it would let two writers lock different files.
      private def with_lock(& : ->) : Nil
        lock_path = "#{@path}#{LOCK_SUFFIX}"
        io = SafeOpen.lock_file(lock_path, FILE_MODE)
        if io.is_a?(Errno)
          reason = io == Errno::ELOOP ? "is a symbolic link" : io.to_s
          raise Error.new("cannot open known_hosts lock #{lock_path}: #{reason}")
        end

        begin
          check_file(io.info, lock_path, "known_hosts lock")
          io.flock_exclusive { yield }
        ensure
          io.close
        end
      end

      # The key of the first pin for `label`, or nil. Every line is parsed, so a
      # malformed one after the match is still refused. Two pins for the same
      # normalized label must agree: a later one that disagrees is an `Error`,
      # because silently trusting the first could hide a key someone added.
      private def find_pin(content : String, label : String) : String?
        pinned = nil
        content.each_line.with_index(1) do |line, number|
          host_label, key = parse_line(line, number) || next
          next unless normalize_label(host_label) == label
          if (first = pinned) && first != key
            raise Error.new(
              "known_hosts #{@path} line #{number} pins a different key for #{label}; " \
              "remove the duplicate conflicting entry before connecting")
          end
          pinned ||= key
        end
        pinned
      end

      # The label and key of a pin line, or nil for a blank or comment line. A
      # pin may be followed by a `#` comment.
      private def parse_line(line : String, number : Int32) : {String, String}?
        entry = line.strip
        return if entry.empty? || entry.starts_with?('#')
        if entry.valid_encoding?
          fields = entry.split
          comment = fields[2]?
          if fields.size >= 2 && LABEL.matches?(fields[0]) && (!comment || comment.starts_with?('#'))
            return {fields[0], fields[1]}
          end
        end
        raise Error.new(
          "malformed entry at #{@path} line #{number}; expected \"host:port key [# comment]\"")
      end

      # Reads the whole file through a descriptor opened no-follow, capped at
      # `MAX_FILE_BYTES` so a giant file cannot cost an unbounded allocation.
      private def read_verified : String
        content = IO::Memory.new
        open_verified do |io|
          if IO.copy(io, content, MAX_FILE_BYTES + 1) > MAX_FILE_BYTES
            raise Error.new("known_hosts #{@path} is larger than #{MAX_FILE_BYTES} bytes")
          end
        end
        text = content.to_s.lchop(BOM)
        refuse_bare_carriage_return(text)
        text
      end

      # Lines end in LF or CRLF. A CR alone would hide the lines after it inside
      # the one before, and behind a comment that drops every pin in the file.
      private def refuse_bare_carriage_return(text : String) : Nil
        bytes = text.to_slice
        bytes.each_with_index do |byte, index|
          next unless byte == '\r'.ord
          next if bytes[index + 1]? == '\n'.ord
          number = bytes[0, index].count('\n'.ord.to_u8) + 1
          raise Error.new(
            "bare carriage return in known_hosts #{@path} line #{number}; end lines with LF or CRLF")
        end
      end

      # The checks run on the open descriptor's own stat, so a file swapped in
      # between a path check and the open is still caught. See `SafeOpen` for
      # what the open itself refuses.
      private def open_verified(& : IO::FileDescriptor ->) : Nil
        io = SafeOpen.read_only(@path)
        if io.is_a?(Errno)
          reason = io == Errno::ELOOP ? "is a symbolic link" : io.to_s
          raise Error.new("cannot open known_hosts #{@path}: #{reason}")
        end

        begin
          check_file(io.info, @path, "known_hosts")
          yield io
        ensure
          io.close
        end
      end

      private def check_file(info : File::Info, path : String, what : String) : Nil
        SafePath.check_file(info, path, what)
        mode = info.permissions.value.to_i32
        if (mode & UNSAFE_MODE_BITS) != 0
          raise Error.new(
            "#{what} #{path} is group or world writable (mode 0#{mode.to_s(8)}); chmod 600 it before connecting")
        end
      end

      # The temp file sits in the target's directory so the rename is atomic, and
      # O_EXCL creation means a link planted at the temp name cannot be written
      # through either.
      private def write_atomically(dir : String, content : String) : Nil
        temp = File.tempfile(TEMP_PREFIX, ".tmp", dir: dir)
        temp_path = temp.path
        raise Error.new("cannot create a temporary file next to #{@path}") unless temp_path
        begin
          temp.print(content)
          temp.flush
          temp.fsync
          temp.chmod(FILE_MODE)
          temp.close
          File.rename(temp_path, @path)
        ensure
          File.delete(temp_path) if File.exists?(temp_path)
        end
      end

      # A label that does not round-trip through `parse_line` would poison every
      # later lookup — whitespace splits the pin line into fields that no longer
      # parse — or bind nothing at all, when a leading `#` turns the line into a
      # comment. Such a write is refused before the file is touched.
      private def check_label(label : String) : Nil
        if label.starts_with?('#') || label.each_char.any? { |char| char.control? || char.whitespace? }
          raise Error.new(
            "host #{label.inspect} cannot be recorded in known_hosts #{@path}: " \
            "it contains whitespace, control characters or a leading '#' " \
            "that would not survive a pin line")
        end

        parsed =
          begin
            parse_line("#{label} age1key", 1)
          rescue Error
            nil
          end
        return if parsed && parsed[0] == label
        raise Error.new(
          "host #{label.inspect} cannot be recorded in known_hosts #{@path}: " \
          "the pin line it would write does not parse back")
      end

      # A bracketed IPv6 host keeps the port separator unambiguous.
      private def label_for(host : String, port : Int32) : String
        host = normalize_host(host)
        host.includes?(':') ? "[#{host}]:#{port}" : "#{host}:#{port}"
      end

      # A label as the file spells it, in the form `label_for` builds, so that a
      # pin written with capitals, a trailing dot, brackets around a hostname
      # that has no colon, or a zero-padded port still matches. A dead spelling
      # would silently drop the pin and make first contact fall back to TOFU.
      private def normalize_label(label : String) : String
        host, _, port = label.rpartition(':')
        host = host[1...-1] if host.starts_with?('[')
        host = normalize_host(host)
        port = port.to_i64?.try(&.to_s) || port
        host.includes?(':') ? "[#{host}]:#{port}" : "#{host}:#{port}"
      end

      # Host names are case-insensitive (in ASCII only) and a trailing dot names
      # the same host. The zone of an IPv6 address is an interface name, which
      # is case-sensitive, so it is kept as written.
      private def normalize_host(host : String) : String
        address, separator, zone = host.partition('%')
        "#{address.downcase(Unicode::CaseOptions::ASCII).rchop('.')}#{separator}#{zone}"
      end
    end
  end
end
