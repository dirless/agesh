require "../agesh"
require "socket"

module AgeSh
  module ServerCLI
    def self.run(args : Array(String)) : Nil
      # sshd's hygiene (issue #158): a daemon may be started with its standard
      # streams closed — a script that closes them, a supervisor that never
      # opens them. The host key file, the listening socket and every session
      # pipe would then take the numbers 0-2, and the forked session children
      # would find their own streams duplicated onto descriptors the server
      # itself is using. Open /dev/null on every closed slot, in order, so
      # each open takes the number it is meant for.
      ensure_stdio_open

      # The standard library ends the process when the reader of a stderr pipe is
      # gone. That suits a command, not a server: the next log line, which any
      # peer can cause by connecting, would end every session.
      STDERR.exit_on_broken_pipe = false if STDERR.responds_to?(:exit_on_broken_pipe=)
      Dumpable.disable || Logger.warn("could not make the process non-dumpable")
      # Only a leading flag belongs to this program: later ones are operands.
      case args[0]?
      when "-v", "--version"
        puts "agesh-server v#{Constants::VERSION}"
        return
      when "-h", "--help"
        print_help(STDOUT)
        return
      end

      command = begin
        # A flag that overrides the config file is allowed, but said aloud, so a
        # file edit that seems to have no effect is explained in the log, also
        # when the settings then fail their checks.
        Server::ArgParser.parse_command(args, ->(line : String) { Logger.warn(line) })
      rescue ex : UsageError
        STDERR.puts "Error: #{ex.message}"
        print_help(STDERR)
        LibC.exit(1)
      rescue ex : Server::ConfigError
        # One line for each bad key; the command line is not to blame.
        ex.errors.each { |line| STDERR.puts "Error: #{line}" }
        LibC.exit(1)
      end
      config = command.config

      if command.check_only
        # Like `sshd -t`: the host key is checked, not read or generated.
        begin
          Server::HostKey.check(config.host_key_path)
        rescue ex : Error
          STDERR.puts "Error: #{ex.message}"
          LibC.exit(1)
        end
        puts "agesh-server: configuration is valid"
        return
      end

      Logger.info("agesh-server v#{Constants::VERSION} starting on #{config.bind_address}:#{config.port}")

      # The host key is what a client pins to tell this server from an impostor,
      # so it is loaded (or created) before the port is opened and a failure to
      # do so is fatal: serving without it would authenticate nothing.
      host_key = begin
        Server::HostKey.load_or_generate(config.host_key_path)
      rescue ex : Error
        STDERR.puts "Error: #{ex.message}"
        LibC.exit(1)
      end
      Logger.info("Host key fingerprint: #{host_key.fingerprint}")
      Logger.info("Host key: #{host_key.public_key}")

      server = begin
        Server::Listener.listen(config)
      rescue ex : Socket::BindError | Socket::Addrinfo::Error
        STDERR.puts "Error: cannot listen on #{config.bind_address}:#{config.port}: #{ex.message}"
        LibC.exit(1)
      end

      Logger.info("Listening on #{config.bind_address}:#{config.port}")

      Server::Listener.new(server, config, host_key).run
    end

    # Puts /dev/null on every standard stream the process does not have.
    # Runs before anything else opens a file; a stream that cannot be filled
    # is fatal, because the process is then out of descriptors entirely.
    private def self.ensure_stdio_open : Nil
      (0...3).each do |target|
        next if LibC.fcntl(target, LibC::F_GETFD) >= 0
        fd = LibC.open("/dev/null", LibC::O_RDWR)
        next if fd == target
        LibC.close(fd) if fd >= 0
        # Logger rescues write errors, so a closed stderr cannot raise here.
        Logger.error("cannot open /dev/null for standard stream #{target}: #{Errno.value}")
        LibC.exit(1)
      end
    end

    private def self.print_help(io : IO) : Nil
      io.puts <<-HELP
        agesh-server - AGE-encrypted terminal server

        Usage:
          agesh-server [options] [-- bind-address]

        Options:
          -b, --bind ADDR      Bind address (default: 0.0.0.0, or :: with --ipv6)
              --ipv6           Enable IPv6; without it the server is IPv4 only
          -p, --port PORT      Listen port (default: #{Constants::DEFAULT_PORT})
          -k, --host-key FILE  Long-term host key (default: ~/.age/host_key)
          -c, --config FILE    Read settings from a TOML file (see Configuration)
          -t, --check-config   Check the configuration and the options, print any
                               error, and exit 0 (valid) or 1 without starting
                               (the host key path is checked, never created)
              --allow-users LIST
                               Only these users may log in (comma-separated;
                               the option may repeat)
              --allow-groups LIST
                               Only members of these groups (primary or
                               supplementary) may log in
              --deny-users LIST
                               These users may not log in; deny wins over allow
              --deny-groups LIST
                               Members of these groups may not log in
              --no-root-login  Refuse uid 0 (default: root may log in with a key)
              --no-locked-logins
                               Refuse accounts whose shadow password starts
                               with "!" (default: locked accounts may log in
                               with a key); needs shadow(5), so Linux only
          -v, --version        Show version
          -h, --help           Show this help

        Configuration:
          With -c, the keys bind, ipv6, port, host_key, allow_users,
          allow_groups, deny_users, deny_groups, root_login (false is the
          same as --no-root-login), locked_logins (false is the same as
          --no-locked-logins) and source_ipv6_prefix are read from a TOML
          file; see agesh-server.toml.example. A command-line option overrides the file's
          value for the same setting, and a list option replaces the file's
          list rather than adding to it. --ipv6, --no-root-login and
          --no-locked-logins can only turn a setting on. Each override of a
          value the file sets is logged as a warning. An unknown key, a value of the wrong type or an
          invalid value is an error (all of them are reported in one run), and
          so is a file that is a link, is not owned by root or the server's
          user, is writable by group or others, is in a directory that is, or
          is over 64 KiB. Without -c no file is read.

          Users place post-quantum AGE public keys in ~/.age/authorized_keys
          One age1pq1... key per line, # comments supported. Classical
          age1... keys are not accepted.

          The host key is a post-quantum (X-Wing) key, generated on first
          start. Clients pin its public half in ~/.age/known_hosts and refuse
          a server that presents a different one.

          Connection limits count a source by its IPv4 address or IPv6 prefix
          (source_ipv6_prefix in the config file, /48 by default).
          A source whose connection ends without authenticating is refused
          for a while (5 s, or 30 s after a timeout, doubling up to 10 min).
        HELP
    end
  end
end

AgeSh::ServerCLI.run(ARGV)
