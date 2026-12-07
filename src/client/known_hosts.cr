module AgeSh
  module Client
    # Pins the server host keys this client has seen ("trust on first use").
    #
    # A key is written the first time a server is reached, and any later
    # connection that presents a different key is refused. This is what stops an
    # active attacker from impersonating a server the client has already talked
    # to, which an unauthenticated key exchange cannot do on its own.
    class KnownHosts
      # A group or world writable file could be edited by another local user to
      # get their own key trusted, so it is refused instead of silently used.
      UNSAFE_MODE_BITS = 0o022

      # The file is created 0600 for the same reason the identity is: no other
      # local user should be able to rewrite which servers are trusted.
      FILE_MODE = 0o600
      DIR_MODE  = 0o700

      getter path : String

      # `AGESH_KNOWN_HOSTS` overrides the default so both binaries (and tests)
      # can point at one file without a flag on every command line.
      def self.default_path : String
        if path = ENV["AGESH_KNOWN_HOSTS"]?
          return path unless path.empty?
        end
        File.expand_path(Constants::DEFAULT_KNOWN_HOSTS, home: true)
      end

      def initialize(@path : String)
      end

      # The pinned key for `host:port`, or nil when this host was never seen.
      def lookup(host : String, port : Int32) : String?
        return unless File.exists?(@path)
        check_permissions
        label = label_for(host, port)
        File.each_line(@path) do |line|
          entry = line.strip
          next if entry.empty? || entry.starts_with?('#')
          fields = entry.split
          next unless fields.size == 2
          return fields[1] if fields[0] == label
        end
        nil
      rescue ex : File::Error
        raise Error.new("cannot read known_hosts #{@path}: #{ex.message}")
      end

      # Records a new pin at the end of the file, creating it 0600 when needed.
      def record(host : String, port : Int32, public_key : String) : Nil
        Dir.mkdir_p(File.dirname(@path), mode: DIR_MODE)
        existed = File.exists?(@path)
        File.open(@path, "a", perm: FILE_MODE) do |file|
          File.chmod(@path, FILE_MODE) unless existed
          file.puts("#{label_for(host, port)} #{public_key}")
        end
      rescue ex : File::Error
        raise Error.new("cannot write known_hosts #{@path}: #{ex.message}")
      end

      private def check_permissions : Nil
        mode = File.info(@path).permissions.value
        if (mode & UNSAFE_MODE_BITS) != 0
          raise Error.new(
            "known_hosts #{@path} is group or world writable (mode 0#{mode.to_s(8)}); chmod 600 it before connecting")
        end
      rescue ex : File::Error
        raise Error.new("cannot stat known_hosts #{@path}: #{ex.message}")
      end

      # A bracketed IPv6 host keeps the port separator unambiguous.
      private def label_for(host : String, port : Int32) : String
        host.includes?(':') ? "[#{host}]:#{port}" : "#{host}:#{port}"
      end
    end
  end
end
