require "socket"
require "../support/minitest_helper"

# Drives Session.client_setup and Session.client_exec_setup against a
# hand-written server responder over the two ends of a socket pair.
module SessionSetupFlow
  extend self

  TIMEOUT = 2.seconds

  # One side's outcome: either the value it returned or the exception it raised.
  struct Side(T)
    getter value : T?
    getter error : Exception?

    def initialize(@value : T?, @error : Exception?)
    end
  end

  # A client and a server transport sharing one key, wired to the two ends of a
  # socket pair.
  class Pair
    @left : UNIXSocket
    @right : UNIXSocket

    getter client_io : DuplexIO
    getter server_io : DuplexIO
    getter client : AgeSh::Transport::Session
    getter server : AgeSh::Transport::Session

    # Both sockets time out after TIMEOUT, so a side that stops reading or
    # writing fails its test instead of blocking the suite.
    def initialize
      left, right = UNIXSocket.pair
      [left, right].each do |socket|
        socket.read_timeout = TIMEOUT
        socket.write_timeout = TIMEOUT
      end
      @left = left
      @right = right
      @client_io = DuplexIO.new(left, left)
      @server_io = DuplexIO.new(right, right)
      key = Random::Secure.random_bytes(32)
      @client = AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Client)
      @server = AgeSh::Transport::Session.new(key, AgeSh::Transport::Role::Server)
    end

    # Runs the responder in its own fiber. The client blocks on the reply, so a
    # responder that dies hangs the connection up instead of leaving it waiting.
    def respond(channel : Channel(Side(T)), &responder : -> T) : Nil forall T
      spawn do
        channel.send(Side(T).new(responder.call, nil))
      rescue ex
        channel.send(Side(T).new(nil, ex))
        close
      end
    end

    # Reads the one record the client sends and returns its decrypted payload.
    def read_setup : Bytes
      _, payload = @server.recv_record(AgeSh::Framer.read_message(@server_io))
      payload
    end

    # Replies with a session ready record.
    def write_ready(success : Bool, message : String = "") : Nil
      ready = AgeSh::Messages.write_session_ready(success, message)
      AgeSh::Framer.write_frame(@server_io, @server.send_frame(AgeSh::Constants::TAG_DATA, ready))
    end

    # Replies with a well-formed session ready record under a wrong tag.
    def write_ready_wrong_tag(success : Bool, tag : UInt8, message : String = "") : Nil
      ready = AgeSh::Messages.write_session_ready(success, message)
      AgeSh::Framer.write_frame(@server_io, @server.send_frame(tag, ready))
    end

    # Ends the client's write half, so a second record would arrive as an EOF.
    def finish_client : Nil
      @left.close_write
    end

    def close : Nil
      @left.close rescue nil
      @right.close rescue nil
    end
  end

  # Receives the responder's outcome, or nil when it never arrives.
  def outcome(channel : Channel(Side(T))) : Side(T)? forall T
    select
    when received = channel.receive
      received
    when timeout(TIMEOUT)
      nil
    end
  end

  # Returns the responder's value, re-raising whatever it raised instead.
  def unwrap(side : Side(T)) : T forall T
    if error = side.error
      raise error
    end
    if value = side.value
      return value
    end
    raise "the server responder returned neither a value nor an error"
  end
end

describe AgeSh::Session do
  describe ".client_setup" do
    it "sends one session setup record and accepts a ready reply" do
      pair = SessionSetupFlow::Pair.new
      parsed = Channel(SessionSetupFlow::Side(Tuple(String, UInt32, UInt32, Hash(String, String)))).new(1)

      pair.respond(parsed) do
        payload = pair.read_setup
        assert_equal AgeSh::Constants::MSG_SESSION_SETUP, payload[0]
        setup = AgeSh::Messages.read_session_setup(payload)
        pair.write_ready(true)
        setup
      end

      begin
        AgeSh::Session.client_setup(pair.client, pair.client_io, "xterm-256color", 24_u32, 80_u32, {"FOO" => "bar"})

        side = SessionSetupFlow.outcome(parsed) || flunk "the server responder did not answer"
        term_type, rows, cols, env = SessionSetupFlow.unwrap(side)
        assert_equal "xterm-256color", term_type
        assert_equal 24_u32, rows
        assert_equal 80_u32, cols
        assert_equal({"FOO" => "bar"}, env)
        pair.finish_client
        assert_raises_message(AgeSh::Error, /Unexpected EOF/) do
          AgeSh::Framer.read_message(pair.server_io)
        end
      ensure
        pair.close
      end
    end

    it "raises with the server's message when the session is refused" do
      pair = SessionSetupFlow::Pair.new
      seen = Channel(SessionSetupFlow::Side(String)).new(1)

      pair.respond(seen) do
        term_type = AgeSh::Messages.read_session_setup(pair.read_setup)[0]
        pair.write_ready(false, "nope")
        term_type
      end

      begin
        error = assert_raises_message(AgeSh::Error, "nope") do
          AgeSh::Session.client_setup(pair.client, pair.client_io, "xterm-256color", 24_u32, 80_u32)
        end
        assert_includes error.message.to_s, "Session setup failed"
        side = SessionSetupFlow.outcome(seen) || flunk "the server responder did not answer"
        assert_equal "xterm-256color", SessionSetupFlow.unwrap(side)
      ensure
        pair.close
      end
    end

    it "raises on a ready reply with a wrong record tag" do
      pair = SessionSetupFlow::Pair.new
      seen = Channel(SessionSetupFlow::Side(Bool)).new(1)

      pair.respond(seen) do
        AgeSh::Messages.read_session_setup(pair.read_setup)
        pair.write_ready_wrong_tag(true, AgeSh::Constants::TAG_EXIT_CODE)
        true
      end

      begin
        error = assert_raises_message(AgeSh::Error, /unexpected record tag/) do
          AgeSh::Session.client_setup(pair.client, pair.client_io, "xterm-256color", 24_u32, 80_u32)
        end
        assert_includes error.message.to_s, "Session setup failed"
        side = SessionSetupFlow.outcome(seen) || flunk "the server responder did not answer"
        SessionSetupFlow.unwrap(side)
      ensure
        pair.close
      end
    end
  end

  describe ".client_exec_setup" do
    it "sends one exec setup record whose argv round-trips and accepts a ready reply" do
      pair = SessionSetupFlow::Pair.new
      argv = ["rsync", "--server", ".", "/tmp/a dir"]
      parsed = Channel(SessionSetupFlow::Side(Tuple(Array(String), Hash(String, String)))).new(1)

      pair.respond(parsed) do
        payload = pair.read_setup
        assert_equal AgeSh::Constants::MSG_EXEC_SETUP, payload[0]
        setup = AgeSh::Messages.read_exec_setup(payload)
        pair.write_ready(true)
        setup
      end

      begin
        AgeSh::Session.client_exec_setup(pair.client, pair.client_io, argv, {"X" => "1"})

        side = SessionSetupFlow.outcome(parsed) || flunk "the server responder did not answer"
        received_argv, env = SessionSetupFlow.unwrap(side)
        assert_equal argv, received_argv
        assert_equal({"X" => "1"}, env)
        pair.finish_client
        assert_raises_message(AgeSh::Error, /Unexpected EOF/) do
          AgeSh::Framer.read_message(pair.server_io)
        end
      ensure
        pair.close
      end
    end

    it "raises with the server's message when the command is refused" do
      pair = SessionSetupFlow::Pair.new
      argv = ["rsync", "--server", ".", "/tmp/a dir"]
      seen = Channel(SessionSetupFlow::Side(Array(String))).new(1)

      pair.respond(seen) do
        received_argv, _env = AgeSh::Messages.read_exec_setup(pair.read_setup)
        pair.write_ready(false, "nope")
        received_argv
      end

      begin
        error = assert_raises_message(AgeSh::Error, "nope") do
          AgeSh::Session.client_exec_setup(pair.client, pair.client_io, argv)
        end
        assert_includes error.message.to_s, "Exec setup failed"
        side = SessionSetupFlow.outcome(seen) || flunk "the server responder did not answer"
        assert_equal argv, SessionSetupFlow.unwrap(side)
      ensure
        pair.close
      end
    end

    it "raises on a ready reply with a wrong record tag" do
      pair = SessionSetupFlow::Pair.new
      argv = ["true"]
      seen = Channel(SessionSetupFlow::Side(Bool)).new(1)

      pair.respond(seen) do
        AgeSh::Messages.read_exec_setup(pair.read_setup)
        pair.write_ready_wrong_tag(true, AgeSh::Constants::TAG_STDERR)
        true
      end

      begin
        error = assert_raises_message(AgeSh::Error, /unexpected record tag/) do
          AgeSh::Session.client_exec_setup(pair.client, pair.client_io, argv)
        end
        assert_includes error.message.to_s, "Exec setup failed"
        side = SessionSetupFlow.outcome(seen) || flunk "the server responder did not answer"
        SessionSetupFlow.unwrap(side)
      ensure
        pair.close
      end
    end
  end
end
