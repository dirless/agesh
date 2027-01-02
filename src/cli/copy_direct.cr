require "openrsync-crystal-core"

module AgeSh
  module CopyCLI
    # Direct mode: `age-cp [options] SOURCE [user@]host:DEST` pushes a local
    # source and `age-cp [options] [user@]host:SOURCE DEST` pulls one. The rsync
    # core runs in this process over the agesh command session, so neither end
    # needs rsync: the far end runs `age-cp --rsync-server` (see `CopyServer`),
    # or the program `--rsync-path` names.

    # The rsync protocol version this side announces. Compression (`-z`) needs
    # 30 or later, and 31 is what stock rsync 3.1 and newer speak, so a stock
    # peer settles on the same version it would have used.
    PROTOCOL = 31

    # The program the far end runs when `--rsync-path` is not given.
    REMOTE_PROGRAM = "age-cp"

    # How long a failed copy waits for the far end's status before it gives up.
    FAILURE_DRAIN = 2.seconds

    # How long a finished copy waits for the far end to end the session. TCP
    # keepalive cuts off a black-holed peer in about thirty seconds (15 s idle,
    # then 3 probes 5 s apart), but a far end that stays alive and never ends
    # the session answers the probes, so this bounds that wait to the same
    # thirty seconds rather than letting it hang the copy forever.
    SUCCESS_DRAIN = 30.seconds

    # The lowest bandwidth limit rsync accepts, in bytes per second.
    BWLIMIT_MIN = 512_i64

    # The long options that take a value, in direct mode only. The short ones
    # `-l`, `-p` and `-i` are age-cp's own, as they always were.
    DIRECT_VALUE_OPTIONS = VALUE_OPTIONS.to_a + %w[--rsync-path --bwlimit --exclude --include]

    # What a direct copy asked for, after the command line was read.
    class DirectOptions
      property username : String
      property port : Int32
      property identity : String
      property? strict : Bool = false
      property? progress : Bool = false
      property rsync_path : String? = nil
      # The age-cp program the far end runs, when `rsync_path` is not given.
      # Only a spec changes it, to point at a binary that is not on the far
      # end's PATH.
      property age_cp : String = REMOTE_PROGRAM
      property verbose : Int32 = 0
      property human : OpenRsyncCrystalCore::HumanLevel = OpenRsyncCrystalCore::HumanLevel::Grouped
      property core : OpenRsyncCrystalCore::Options = OpenRsyncCrystalCore::Options.new
      getter rules : OpenRsyncCrystalCore::Rules = OpenRsyncCrystalCore::Rules.new
      getter positional : Array(String) = [] of String

      def initialize(@username : String, @port : Int32, @identity : String)
      end
    end

    # One direct copy, resolved: which way it goes, where the other end is, and
    # the two paths. `local` is the source of a push and the destination of a
    # pull; `remote` is the destination of a push and the source of a pull.
    record DirectPlan, push : Bool, host : String, port : Int32, username : String,
      local : String, remote : String

    # Reads direct mode's command line. Anything it does not carry is refused by
    # name: an rsync switch that was silently dropped would copy something other
    # than what was asked for.
    def self.parse_direct_args(args : Array(String)) : DirectOptions
      args = split_long_values(args, DIRECT_VALUE_OPTIONS)
      # Only missed when neither -l nor the destination names a user.
      options = DirectOptions.new(ENV["USER"]? || "", Constants::DEFAULT_PORT,
        File.expand_path(Constants::DEFAULT_IDENTITY_FILE, home: true))
      # A direct copy is `-az` plus `-rlptgo` unless a `--no-...` switch takes a
      # part away; `-D` (devices and specials) is opt-in, so a pull cannot plant
      # device nodes or fifos from what the far end sent.
      apply_preserve_switch("a", options)
      options.core = options.core.copy_with(compress: true)

      i = 0
      while i < args.size
        i = consume_direct_arg(args, i, options)
        i += 1
      end
      options.strict = true if Client::Connect.strict_from_env?
      options
    end

    private def self.consume_direct_arg(args : Array(String), index : Int32, options : DirectOptions) : Int32
      arg = args[index]
      case arg
      when "-l", "--login"
        index += 1
        options.username = Args.require_value(arg, args[index]?)
      when "-p", "--port"
        index += 1
        options.port = Args.require_port(arg, args[index]?)
      when "-i", "--identity"
        index += 1
        options.identity = Args.require_value(arg, args[index]?)
      when "--strict-host-keys"
        options.strict = true
      when "--rsync-path"
        index += 1
        options.rsync_path = Args.require_value(arg, args[index]?)
      when "--bwlimit"
        index += 1
        options.core = options.core.copy_with(bwlimit: bwlimit_arg(Args.require_value(arg, args[index]?)))
      when "--exclude"
        index += 1
        options.rules.add(Args.require_value(arg, args[index]?), OpenRsyncCrystalCore::RuleType::Exclude)
      when "--include"
        index += 1
        options.rules.add(Args.require_value(arg, args[index]?), OpenRsyncCrystalCore::RuleType::Include)
      else
        if arg.starts_with?("--")
          apply_switch(arg[2..], arg, options)
        elsif arg.starts_with?('-') && arg.size > 1
          apply_cluster(arg, options)
        else
          options.positional << arg
        end
      end
      index
    end

    # The single letters that may be grouped (`-avz`). `-l`, `-p` and `-i` are
    # age-cp's own options with values, so they are never part of a group: the
    # rsync meanings of `-l` (links), `-p` (perms) and `-i` (itemize) are the long
    # names `--links`, `--perms` and `--itemize-changes` (which is refused).
    GROUPABLE = "arvzPnchuDtgo"

    private def self.apply_cluster(arg : String, options : DirectOptions) : Nil
      arg[1..].each_char do |letter|
        unless GROUPABLE.includes?(letter)
          raise UsageError.new("unsupported option: -#{letter} (in #{arg})")
        end
        apply_switch(letter.to_s, "-#{letter}", options)
      end
    end

    # Applies one switch that is a single letter or a long name (without its
    # dashes). `spelling` is what the user typed, for the refusal.
    private def self.apply_switch(key : String, spelling : String, options : DirectOptions) : Nil
      return if apply_preserve_switch(key, options)
      return if apply_selection_switch(key, options)
      return if apply_negation(key, options)

      case key
      when "v", "verbose"
        options.verbose += 1
      when "z", "compress"
        options.core = options.core.copy_with(compress: true)
      when "partial"
        options.core = options.core.copy_with(partial: true)
      when "P"
        options.core = options.core.copy_with(partial: true)
        options.progress = true
      when "progress"
        options.progress = true
      when "h", "human-readable"
        options.human = OpenRsyncCrystalCore::HumanLevel::Decimal
      when "strict-host-keys"
        options.strict = true
      else
        raise UsageError.new("unsupported option: #{spelling}")
      end
    end

    # The switches that choose which attributes of the source are kept. Returns
    # false for any other key.
    private def self.apply_preserve_switch(key : String, options : DirectOptions) : Bool
      case key
      when "a", "archive"
        options.core = options.core.copy_with(recursive: true, preserve_links: true,
          preserve_perms: true, preserve_times: true, preserve_gids: true,
          preserve_uids: true)
      when "r", "recursive"
        options.core = options.core.copy_with(recursive: true)
      when "links"
        options.core = options.core.copy_with(preserve_links: true)
      when "perms"
        options.core = options.core.copy_with(preserve_perms: true)
      when "t", "times"
        options.core = options.core.copy_with(preserve_times: true)
      when "g", "group"
        options.core = options.core.copy_with(preserve_gids: true)
      when "o", "owner"
        options.core = options.core.copy_with(preserve_uids: true)
      when "D"
        options.core = options.core.copy_with(devices: true, specials: true)
      when "devices"
        options.core = options.core.copy_with(devices: true)
      when "specials"
        options.core = options.core.copy_with(specials: true)
      else
        return false
      end
      true
    end

    # The `--no-...` switches, which take a part of the default `-az` away.
    # Returns false for any other key.
    private def self.apply_negation(key : String, options : DirectOptions) : Bool
      core = options.core
      negated = case key
                when "no-recursive" then core.copy_with(recursive: false)
                when "no-links"     then core.copy_with(preserve_links: false)
                when "no-perms"     then core.copy_with(preserve_perms: false)
                when "no-times"     then core.copy_with(preserve_times: false)
                when "no-group"     then core.copy_with(preserve_gids: false)
                when "no-owner"     then core.copy_with(preserve_uids: false)
                when "no-devices"   then core.copy_with(devices: false)
                when "no-specials"  then core.copy_with(specials: false)
                when "no-D"         then core.copy_with(devices: false, specials: false)
                when "no-compress"  then core.copy_with(compress: false)
                end
      return false unless negated
      options.core = negated
      true
    end

    # The switches that choose what is compared, what is removed on the far end,
    # and which links are written. Returns false for any other key.
    private def self.apply_selection_switch(key : String, options : DirectOptions) : Bool
      case key
      when "n", "dry-run"
        options.core = options.core.copy_with(dry_run: OpenRsyncCrystalCore::DryRun::Full)
      when "c", "checksum"
        options.core = options.core.copy_with(checksum: true)
      when "u", "update"
        options.core = options.core.copy_with(update: true)
      when "delete"
        options.core = options.core.copy_with(del: OpenRsyncCrystalCore::DeleteMode::Unspecified)
      when "safe-links"
        options.core = options.core.copy_with(safe_links: true)
      else
        return false
      end
      true
    end

    # `--bwlimit`: a rate in KiB per second unless a suffix says otherwise, read
    # through the core's size grammar so the rules match rsync's.
    def self.bwlimit_arg(value : String) : Int64
      OpenRsyncCrystalCore::SizeArg.parse_size(value, "bwlimit", BWLIMIT_MIN, 'K')
    rescue ex : OpenRsyncCrystalCore::Error
      raise UsageError.new(ex.message || "invalid --bwlimit")
    end

    # Resolves the two operands into a plan. Exactly one of them must name a
    # host: a copy between two remote ends has no peer in between, and one with
    # no remote end is a local copy this tool does not make.
    def self.direct_plan(options : DirectOptions) : DirectPlan
      validate_direct_operands(options.positional)
      source, dest = options.positional[0], options.positional[1]

      source_remote = split_direct_destination(options.username, source)
      dest_remote = split_direct_destination(options.username, dest)
      if source_remote && dest_remote
        raise UsageError.new("both source and destination are remote; one end must be local")
      end
      if dest_remote
        remote = direct_endpoint(dest_remote)
        DirectPlan.new(true, remote.host, options.port, remote.username, source, remote.remote_path)
      elsif source_remote
        remote = direct_endpoint(source_remote)
        DirectPlan.new(false, remote.host, options.port, remote.username, dest, remote.remote_path)
      else
        raise UsageError.new("neither operand names a host: write the remote end as [user@]host:path")
      end
    end

    # Checks the user name and expands a leading '~' the way a remote shell would
    # have, for either direction.
    private def self.direct_endpoint(destination : DirectDestination) : DirectDestination
      if destination.username.empty?
        raise UsageError.new("cannot determine username (USER not set); specify user@host explicitly")
      end
      DirectDestination.new(destination.username, destination.host,
        expand_destination_tilde(destination.remote_path))
    end

    # Require exactly one source and one destination. Refusing extra operands
    # catches typos (e.g. a stray valid filename) instead of silently copying
    # something the user didn't intend.
    private def self.validate_direct_operands(positional : Array(String)) : Nil
      if positional.size < 2
        raise UsageError.new("source and destination required")
      elsif positional.size > 2
        raise UsageError.new("too many arguments (#{positional.size}); expected one source and one destination")
      end
    end

    # The core's options as both ends must hold them. The core's server role never
    # offers its methods by name, so two age-cp ends would settle on the old
    # defaults, MD5 and zlib, which are slower. Naming xxHash and zstd settles
    # both ends on them. A stock rsync does negotiate, and may be built without
    # either, so nothing is named to one.
    #
    # xxHash is not a cryptographic hash, and does not need to be: it checks that
    # a file was rebuilt correctly, and the session authenticates every record.
    def self.core_options(options : DirectOptions) : OpenRsyncCrystalCore::Options
      return options.core if options.rsync_path
      core = options.core.copy_with(checksum_choice: OpenRsyncCrystalCore::Checksum::Algorithm::XXH128)
      return core unless core.compress
      core.copy_with(compress_choice: OpenRsyncCrystalCore::Compression::Zstd)
    end

    # The argv the far end runs: the age-cp server mode with the words the core
    # builds for `rsync --server`, or `--rsync-path`'s program with those words
    # and nothing else, which is how a stock rsync is reached.
    def self.remote_argv(options : DirectOptions, plan : DirectPlan) : Array(String)
      # Without a host the core's argv starts with its remote program word
      # (`rsync`, or the program the options name); this side picks the program
      # itself, so that word is dropped.
      core = core_options(options)
      built = if plan.push
                OpenRsyncCrystalCore::ServerArgs.build(core, :sender, sink: plan.remote,
                  protocol: PROTOCOL, verbose: options.verbose)
              else
                OpenRsyncCrystalCore::ServerArgs.build(core, :receiver, sources: [plan.remote],
                  protocol: PROTOCOL, verbose: options.verbose)
              end
      words = built[1..]
      if program = options.rsync_path
        [program] + words
      else
        [options.age_cp, CopyServer::MODE] + words
      end
    rescue ex : OpenRsyncCrystalCore::Error
      raise UsageError.new(ex.message || "the options cannot be combined")
    end

    # Whether the command line is the far end's server mode.
    def self.server_mode?(args : Array(String)) : Bool
      args[0]? == CopyServer::MODE
    end

    # Runs one direct copy and returns the status to exit with.
    # `identity` is the key to use; when it is not given, the identity file
    # named by the options is read. An identity read here is wiped when the
    # copy ends; one handed in is the caller's to wipe.
    def self.run_direct_copy(options : DirectOptions, plan : DirectPlan,
                             identity : Client::Identity? = nil) : Int32
      argv = remote_argv(options, plan)
      own_identity = identity.nil?
      identity ||= Client::Identity.load_or_exit(File.expand_path(options.identity))
      socket, transport = open_tunnel(plan.host, plan.port, plan.username, identity, options.strict?, argv)
      copy_over(transport, socket, options, plan, argv.first)
    rescue ex : IO::TimeoutError
      report_error("connection to #{plan.host}:#{plan.port} timed out (#{ex.message})")
      1
    rescue ex : AgeSh::Error
      report_error(ex.message || "")
      1
    rescue ex : Socket::Error
      report_error(ex.message || "")
      1
    ensure
      identity.try(&.wipe) if own_identity
    end

    # The core's side of the copy over an open session. The socket is closed
    # here, whatever happens.
    private def self.copy_over(transport : Transport::Session, socket : TCPSocket,
                               options : DirectOptions, plan : DirectPlan, program : String?) : Int32
      writer = Client::Writer.new(transport, socket)

      # Fresh key material from time to time, as a shell or tunnel session gets;
      # a failure that is not the socket closing ends the copy.
      rekey_failure = Client::Failure.new
      rekey = Rekey::Client.new(transport, writer, ->(ex : Exception) do
        if ex.is_a?(IO::Error)
          Logger.debug("Rekey stopped: #{ex.message}")
        else
          rekey_failure.record(ex)
          socket.close rescue nil
        end
      end)
      stop_rekey = Channel(Nil).new
      rekey.start(stop_rekey)
      reader = TunnelReader.new(transport, socket, rekey, stderr: error_io, escape_stderr: true)
      stream = SessionStream.new(reader, writer)

      begin
        status = transfer(stream, options, plan)
        stream.close
        unless stream.drain(SUCCESS_DRAIN)
          # A far end that stays alive but never ends the session would hang the
          # copy forever, so it is treated as a failed drain: the failure path
          # reports the error and exits non-zero.
          raise IO::Error.new("the far end never ended the session " \
                              "(no session end within #{SUCCESS_DRAIN.total_seconds.round(0).to_i} seconds)")
        end
        if failure = rekey_failure.get
          raise failure
        end
        finish(status, reader)
      rescue ex : OpenRsyncCrystalCore::Error | IO::Error | AgeSh::Error
        # The far end may still be sending its status, which is what says why
        # the copy failed, so it is waited for a while before it is read.
        stream.drain(FAILURE_DRAIN)
        # A failed rekey closes the socket, so the core only sees the stream
        # break off; the rekey's own error is the one worth showing.
        cause = rekey_failure.get
        failed(cause || ex, stream, reader, plan, program)
      ensure
        stop_rekey.close
        rekey.wipe
        socket.close rescue nil
        reader.wipe
        # The transport keys live only for the transfer; zeroize them so a
        # core dump cannot carry them.
        transport.wipe
      end
    end

    # Runs the handshake and the role this side plays, and returns the status
    # the core's own counters give: 23 when something did not transfer.
    private def self.transfer(stream : SessionStream, options : DirectOptions, plan : DirectPlan) : Int32
      core = core_options(options)
      session = OpenRsyncCrystalCore::Session.new(
        OpenRsyncCrystalCore::Wire.new(stream), local_version: PROTOCOL,
        wants_compression: core.compress, compression_choice: core.compress_choice,
        checksum_choice: core.checksum_choice)
      progress = CopyProgress.new(STDOUT, stream) if options.progress?
      begin
        OpenRsyncCrystalCore::Handshake.client(session)
        line_options = options.verbose > 0 ? core.copy_with(out_format: "%n%L") : core
        if plan.push
          push(session, line_options, options, plan, progress)
        else
          pull(session, line_options, options, plan, progress)
        end
      ensure
        progress.try(&.finish)
        session.close
      end
    end

    # The sending role: the local source goes to the remote destination.
    private def self.push(session : OpenRsyncCrystalCore::Session, line_options : OpenRsyncCrystalCore::Options,
                          options : DirectOptions, plan : DirectPlan,
                          progress : CopyProgress?) : Int32
      sender = OpenRsyncCrystalCore::Sender.new(session, line_options, [plan.local], options.rules)
      sender.diagnostics = STDERR
      sender.progress = progress
      sender.itemize_io = STDOUT if options.verbose > 0
      started = Time.instant
      sender.run
      progress.try(&.finish)
      report(sender.stats, started, options)
      sender.errors.zero? ? 0 : PARTIAL
    end

    # The receiving role: the remote source is written under the local
    # destination. The source names are passed so the peer's names are checked.
    private def self.pull(session : OpenRsyncCrystalCore::Session, line_options : OpenRsyncCrystalCore::Options,
                          options : DirectOptions, plan : DirectPlan,
                          progress : CopyProgress?) : Int32
      receiver = OpenRsyncCrystalCore::Receiver.new(session, line_options, plan.local, options.rules,
        sources: [plan.remote])
      receiver.diagnostics = STDERR
      receiver.progress = progress
      receiver.itemize_io = STDOUT if options.verbose > 0
      started = Time.instant
      receiver.run
      progress.try(&.finish)
      report(receiver.stats, started, options)
      receiver.errors.zero? ? 0 : PARTIAL
    end

    # Exit status rsync gives a transfer that could not move everything.
    PARTIAL = 23

    private def self.report(stats : OpenRsyncCrystalCore::TransferStats, started : Time::Instant, options : DirectOptions) : Nil
      return unless options.verbose > 0

      stats.summary(STDOUT, Time.instant - started, options.human)
    end

    # The status of a finished copy. The remote command's own status counts: a
    # copy the far end reported as failed is not a success here, whatever this
    # side counted.
    private def self.finish(status : Int32, reader : TunnelReader) : Int32
      unless reader.exit_code_reported?
        STDERR.puts "Error: the remote command ended without reporting an exit status"
        return TunnelReader::NO_EXIT_CODE
      end
      remote = reader.exit_code
      if remote != 0
        STDERR.puts "Error: the remote command exited with status #{remote}"
        return remote
      end
      status
    end

    # A failure of the copy. Before the first byte from the far end, the far end
    # never ran the core: it is missing, or too old to have the server mode, and
    # the message says so and names the way to reach a host with stock rsync.
    private def self.failed(ex : Exception, stream : SessionStream, reader : TunnelReader,
                            plan : DirectPlan, program : String?) : Int32
      remote = reader.exit_code_reported? ? reader.exit_code : nil
      if !stream.received_data?
        program_name = program || REMOTE_PROGRAM
        report_error("#{plan.host} did not start the copy with #{program_name}" \
                     "#{remote ? " (exit status #{remote})" : ""}: #{ex.message}")
        error_io.puts "The remote program must be installed on #{Sanitize.text(plan.host)} and be this version of age-cp. " \
                      "For a host that has only the stock rsync, use --rsync-path=rsync."
        return remote && remote != 0 ? remote : 1
      end

      report_error(ex.message || "")
      return remote if remote && remote != 0
      ex.is_a?(OpenRsyncCrystalCore::ProtocolError) ? 2 : 12
    end
  end
end
