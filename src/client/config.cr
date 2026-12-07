module AgeSh
  module Client
    struct Config
      getter host : String
      getter port : Int32
      getter username : String
      getter identity_file : String
      # Where the server host keys this client has seen are pinned.
      getter known_hosts_file : String

      def initialize(
        @host : String,
        @port : Int32,
        @username : String,
        @identity_file : String,
        @known_hosts_file : String = KnownHosts.default_path,
      )
      end
    end
  end
end
