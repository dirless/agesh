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

    # Runs one connection and exits with its status. Diagnostics go to standard
    # error, which the session carries back to the client as its own stream, so
    # they are never read as protocol data. Both streams are flushed first: the
    # last bytes of the protocol are often still buffered when the run ends, and
    # `_exit` does not flush them.
    def self.serve(words : Array(String)) : NoReturn
      # The server writes its log to standard error, and a line there reaches
      # the client's terminal. Only what the core reports is worth showing.
      Logger.level = Logger::WARN
      status = OpenRsyncCrystalCore::Server.run(words, STDIN, STDOUT, STDERR)
      STDOUT.flush
      STDERR.flush
      LibC._exit(status)
    end
  end
end
