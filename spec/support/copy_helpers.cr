require "file_utils"
require "socket"
require "system/user"
require "./minitest_helper"

# Helpers for the copy specs: a server in this process that answers agesh
# sessions, a client identity written to a file, and tree snapshots to compare
# a copy with its source.

# The account the copies run as, so the session's ids match and the privilege
# drop is the ordinary one.
def copy_spec_username : String
  System::User.find_by(id: LibC.getuid.to_s).username
rescue System::User::NotFoundError
  ENV["USER"]? || "nobody"
end

# The reason a spec that starts this binary as the far end must skip, or nil.
# The far end's session child is held to RLIMIT_NPROC, which counts every
# thread of the user, not only the child's, so a busy account cannot start a
# Crystal program at all. Skipping says so, rather than failing the copy.
def copy_spec_far_end_skip_reason : String?
  reason = spec_fork_room_skip_reason
  reason && "the far end #{reason}"
end

# A client identity in a file of its own, with the public key the server must
# accept. The identity is the one the session authenticates with.
record CopySpecIdentity, identity : AgeSh::Client::Identity, path : String

# One fresh identity per authentication: `Authentication.client` wipes the
# private key of the identity it proves with, so a spec that opens more than
# one session needs one identity per session.
class CopySpecIdentitySet
  @identities = [] of AgeSh::Client::Identity
  getter path : String

  def initialize(@path : String)
  end

  def next : AgeSh::Client::Identity
    identity = AgeSh::Client::Identity.load(path)
    @identities << identity
    identity
  end

  def wipe_all : Nil
    @identities.each(&.wipe)
  end
end

# A server in this process: a TCP listener that serves each connection with the
# agesh connection handler, against an authorized_keys file of the spec's own.
# Yields the port and a set of fresh client identities (one per session: the
# previous identity's private key is wiped when its session authenticates); the
# client's known hosts are a file in the same private directory, reached
# through AGESH_KNOWN_HOSTS.
def with_copy_server(& : Int32, CopySpecIdentitySet ->) : Nil
  host_key = spec_host_key
  dir = File.tempname("agesh-copy-spec")
  Dir.mkdir_p(dir, 0o700)
  seed = copy_spec_identity(dir)
  identities = CopySpecIdentitySet.new(seed.path)
  key_path = File.join(dir, "authorized_keys")
  File.write(key_path, "#{seed.identity.public_key}\n")
  File.chmod(key_path, 0o600)

  listener = TCPServer.new("127.0.0.1", 0)
  port = listener.local_address.port
  resolver = Proc(String, {String, LibC::UidT}?).new { |_name| {key_path, LibC.getuid} }
  config = AgeSh::Server::Config.new(nologin_path: "/nonexistent/agesh-nologin")
  # The connection fibers are counted so the helper can wait for them: a
  # connection logs whatever it has to say as it ends, and a line written
  # after the spec ends lands in the log capture of the next spec.
  in_flight = Atomic(Int32).new(0)
  accept_done = Channel(Nil).new(1)
  spawn do
    while socket = listener.accept?
      in_flight.add(1)
      spawn do
        AgeSh::Server::Connection.new(socket, config, host_key, resolver).run
      rescue ex
        AgeSh::Logger.debug("copy spec connection error: #{ex.message}")
      ensure
        in_flight.add(-1)
      end
    end
  ensure
    accept_done.send(nil)
  end

  previous = ENV["AGESH_KNOWN_HOSTS"]?
  ENV["AGESH_KNOWN_HOSTS"] = File.join(dir, "known_hosts")
  begin
    yield port, identities
  ensure
    identities.wipe_all
    if previous
      ENV["AGESH_KNOWN_HOSTS"] = previous
    else
      ENV.delete("AGESH_KNOWN_HOSTS")
    end
    listener.close rescue nil
    # Let the accept loop and every connection fiber finish before the spec
    # ends, so none of their log lines is written after this point.
    select
    when accept_done.receive
    when timeout(5.seconds)
    end
    deadline = Time.instant + 10.seconds
    while in_flight.get > 0 && Time.instant < deadline
      sleep 10.milliseconds
    end
    FileUtils.rm_rf(dir) rescue nil
  end
end

# A fresh post-quantum identity, written to `dir` as an identity file the
# command line can name.
def copy_spec_identity(dir : String) : CopySpecIdentity
  secret, public_text = AgeSh::Crypto::PQKey.generate
  seed = AgeSh::Crypto::PQKey.parse_secret(secret)
  private_key = AgeSh::Crypto::PQKey.expand(seed)
  public_bytes = private_key.public_key
  identity = AgeSh::Client::Identity.new(AgeSh::Crypto::PQKey.public_key_string(public_bytes), public_bytes, private_key)
  path = File.join(dir, "identity")
  File.write(path, AgeSh::Client::Identity.file_contents(secret, public_text))
  File.chmod(path, 0o600)
  CopySpecIdentity.new(identity, path)
end

# A small tree with what a copy must keep: a name with spaces and a ';', an
# empty file, a symlink, and a file of several megabytes with a partial last
# record.
def copy_spec_make_tree(root : String) : Nil
  Dir.mkdir_p(File.join(root, "dir with space"))
  File.write(File.join(root, "plain.txt"), "hello\n")
  File.write(File.join(root, "dir with space", "a name;with more.txt"), "spaces and a semicolon\n")
  File.write(File.join(root, "empty.bin"), "")
  File.symlink("plain.txt", File.join(root, "link-to-plain"))
  File.write(File.join(root, "dir with space", "big.bin"), Random::Secure.random_bytes(3 * 1024 * 1024 + 17))
end

# What a tree holds, by relative path: the content of a file, the target of a
# link, or the word "dir". Two trees are the same copy when these are equal.
def copy_spec_snapshot(root : String) : Hash(String, String)
  result = {} of String => String
  copy_spec_snapshot_into(root, "", result)
  result
end

private def copy_spec_snapshot_into(root : String, relative : String, result : Hash(String, String)) : Nil
  Dir.children(File.join(root, relative)).each do |name|
    path = File.join(root, relative, name)
    entry = relative.empty? ? name : File.join(relative, name)
    info = File.info(path, follow_symlinks: false)
    if info.symlink?
      result[entry] = "link:#{File.readlink(path)}"
    elsif info.directory?
      result[entry] = "dir"
      copy_spec_snapshot_into(root, entry, result)
    else
      result[entry] = "file:#{File.read(path)}"
    end
  end
end

# The options for a copy to `port` as `username`, with this binary as the age-cp
# the far end runs.
def copy_spec_options(username : String, port : Int32, args : Array(String) = [] of String) : AgeSh::CopyCLI::DirectOptions
  options = AgeSh::CopyCLI.parse_direct_args(["-l", username, "-p", port.to_s] + args)
  options.age_cp = Process.executable_path || raise "no executable path"
  options
end
