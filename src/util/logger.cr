module AgeSh
  module Logger
    DEBUG = 0
    INFO  = 1
    WARN  = 2
    ERROR = 3

    # Runtime log level. Defaults to DEBUG for -Ddebug builds, INFO otherwise,
    # and can be overridden at startup (e.g. an `--debug` CLI flag).
    {% begin %}
      {% if flag?(:debug) %}
        @@level = 0
      {% else %}
        @@level = 1
      {% end %}
    {% end %}

    # Where the lines go. A spec points it at a buffer to read them back.
    class_property io : IO = STDERR

    def self.level=(level : Int32) : Nil
      @@level = level
    end

    def self.level : Int32
      @@level
    end

    def self.debug(msg : String)
      return if @@level > DEBUG
      write "[DEBUG] #{msg}"
    end

    def self.info(msg : String)
      return if @@level > INFO
      write "[INFO] #{msg}"
    end

    def self.warn(msg : String)
      return if @@level > WARN
      write "[WARN] #{msg}"
    end

    def self.error(msg : String)
      return if @@level > ERROR
      write "[ERROR] #{msg}"
    end

    # A line that cannot be written is lost, never raised: a full disk or a log
    # reader that went away must not end the accept loop, and every session
    # with it, at the next connection.
    private def self.write(line : String) : Nil
      @@io.puts line
    rescue IO::Error
    end
  end
end
