module AgeSh
  # A command line the tool cannot act on. Handling it is the same in all three
  # binaries: one line on stderr, the usage text on stderr, exit 1.
  class UsageError < Error; end

  # Argument helpers shared by the command-line entry points. They return a
  # value or nil instead of exiting, so the rules can be tested on their own.
  module Args
    MIN_PORT =      1
    MAX_PORT = 65_535

    # Parses a port argument. Returns nil for a missing value, for anything that
    # is not plain decimal digits, and for a number outside 1..65535.
    def self.parse_port(value : String?) : Int32?
      return unless value
      return if value.empty?
      return unless value.each_char.all?(&.ascii_number?)
      port = value.to_i?
      return unless port
      return unless MIN_PORT <= port <= MAX_PORT
      port
    end

    # The port named by `option`, or a usage error saying what was wrong. A
    # missing value is as fatal as an unusable one: falling back to the default
    # would connect somewhere the user did not ask for.
    def self.require_port(option : String, value : String?) : Int32
      if port = parse_port(value)
        port
      else
        raise UsageError.new("invalid port for #{option}: #{value.inspect} (expected #{MIN_PORT}..#{MAX_PORT})")
      end
    end

    # The value of an option that takes one, or a usage error. A trailing
    # option with no value is a typo, not a request for the default.
    def self.require_value(option : String, value : String?) : String
      value || raise UsageError.new("#{option} requires a value")
    end

    # Splits a command line at the first bare "--": the part before it holds the
    # options and the part after it is positional, so a host or address that
    # starts with "-" is usable. The second array is empty when there is no "--".
    def self.split_end_of_options(args : Array(String)) : {Array(String), Array(String)}
      index = args.index("--")
      return {args, [] of String} unless index
      {args[0...index], args[index + 1..]}
    end
  end
end
