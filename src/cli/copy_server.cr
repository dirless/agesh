require "openrsync-crystal-core"

module AgeSh
  # The far end of a direct copy: `age-cp --rsync-server ARGS...` runs the rsync
  # core's server role over standard input and output, the way `rsync --server`
  # does for a stock client. The client sends the same words `ServerArgs` builds
  # for `rsync --server`, after this mode word.
  #
  # The mode word is only recognised as the first argument, and the tunnel and
  # direct forms never start with it, so the two cannot be confused. The server
  # is an ordinary exec'd program: it runs after the agesh session has forked
  # and dropped privileges, like any command, and nothing in this module runs
  # in the forked child.
  module CopyServer
    # The first argument that selects this mode.
    MODE = "--rsync-server"

    # The one core option a crafted far-end command line must not carry:
    # `--max-alloc` raises the per-read and file-list allocation ceilings the
    # core would otherwise hold at its one-gibibyte default (issue #145).
    # age-cp never emits the word — the core's `ServerArgs.build` writes it
    # only when the client's options carry a value other than the default,
    # and agesh's client never sets one — so its presence can only come from
    # a peer crafting the command line itself, and the run is refused before
    # a single byte moves.
    MAX_ALLOC_OPTION = "--max-alloc"

    # The first word that sets the allocation ceiling, if any. Both the
    # `--max-alloc=SIZE` spelling the core's parser accepts and the bare word
    # are refused here, so the rule lives in one place.
    def self.max_alloc_word(words : Array(String)) : String?
      words.find { |word| word == MAX_ALLOC_OPTION || word.starts_with?(MAX_ALLOC_OPTION + "=") }
    end

    # Runs one connection and exits with its status. Diagnostics go to standard
    # error, which the session carries back to the client as its own stream, so
    # they are never read as protocol data. Both streams are flushed first: the
    # last bytes of the protocol are often still buffered when the run ends, and
    # `_exit` does not flush them.
    def self.serve(words : Array(String)) : NoReturn
      # The server writes its log to standard error, and a line there reaches
      # the client's terminal. Only what the core reports is worth showing.
      Logger.level = Logger::WARN
      if word = max_alloc_word(words)
        STDERR.puts("age-cp: refusing #{Sanitize.text(word)}: server mode does not " \
                    "accept --max-alloc; the allocation ceiling is fixed")
        STDERR.flush
        LibC._exit(1)
      end
      status = OpenRsyncCrystalCore::Server.run(words, STDIN, STDOUT, STDERR)
      STDOUT.flush
      STDERR.flush
      LibC._exit(status)
    end
  end
end
