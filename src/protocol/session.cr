module AgeSh
  # Session setup and encrypted data channel.
  #
  # After authentication, the client sends terminal parameters and environment.
  # The server allocates a PTY and confirms readiness. After that, raw encrypted
  # data flows bidirectionally (no more framing).
  module Session
    # Client sends session setup parameters (interactive shell mode).
    def self.client_setup(
      transport : Transport::Session,
      io : IO,
      term_type : String,
      rows : UInt32,
      cols : UInt32,
      env : Hash(String, String) = {} of String => String,
    ) : Nil
      setup = Messages.write_session_setup(term_type, rows, cols, env)
      Framer.write_frame(io, transport.send_frame(Constants::TAG_DATA, setup))

      # Read session ready
      encrypted_ready = Framer.read_message(io)
      tag, ready_data = transport.recv_record(encrypted_ready)
      tag == Constants::TAG_DATA || raise Error.new("Session setup failed: unexpected record tag #{tag}")
      success, message = Messages.read_session_ready(ready_data)
      success || raise Error.new("Session setup failed: #{Sanitize.text(message)}")

      Logger.debug("Session setup complete")
    end

    # Client sends exec setup parameters (command mode, no PTY).
    def self.client_exec_setup(
      transport : Transport::Session,
      io : IO,
      argv : Array(String),
      env : Hash(String, String) = {} of String => String,
    ) : Nil
      setup = Messages.write_exec_setup(argv, env)
      Framer.write_frame(io, transport.send_frame(Constants::TAG_DATA, setup))

      # Read session ready (may contain error if command check failed)
      encrypted_ready = Framer.read_message(io)
      tag, ready_data = transport.recv_record(encrypted_ready)
      tag == Constants::TAG_DATA || raise Error.new("Exec setup failed: unexpected record tag #{tag}")
      success, message = Messages.read_session_ready(ready_data)
      success || raise Error.new("Exec setup failed: #{Sanitize.text(message)}")

      Logger.debug("Exec session setup complete")
    end
  end
end
