# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

```sh
# Build both binaries (release, optimized for the local CPU)
just build

# Run tests (minitest, randomized seed)
just spec

# Lint: format check + ameba static analysis
just lint

# Statically linked binaries (all shards are pure Crystal; no static C libs needed)
just build-static

# Run a single spec file
crystal spec spec/protocol/handshake_spec.cr

# Debug build (faster compile, includes debug info)
crystal build src/cli/server.cr -o bin/agesh-server
crystal build src/cli/client.cr -o bin/agesh
crystal build src/cli/copy_main.cr -o bin/age-cp  # links zlib (openrsync-crystal-core)
```

## Architecture

agesh is an AGE-encrypted, post-quantum-only remote shell (protocol 12). Everything lives under the `AgeSh` module. `src/agesh.cr` is the shared require file that all three CLI entry points (`src/cli/server.cr`, `src/cli/client.cr`, `src/cli/copy_main.cr`) pull in.

### Five-phase protocol

Each connection goes through these phases in `Server::Connection#run` and `ClientCLI.run` (or `CopyCLI.open_tunnel` for `age-cp`):

1. **Version exchange and key exchange** — `Handshake.server/client` exchanges protocol version 12 (anything else is refused, with no fallback), then the client's ephemeral X-Wing (ML-KEM-768 + X25519) encapsulation key and nonce, and the server's ciphertext and long-term X-Wing host key. The client seals H1 (`Transcript.relay_binding`) to the host key; the server answers with a host proof only if the opened plaintext equals H1 in constant time. H2 (`Transcript.session_hash`) hashes H1 with the host challenge and proof. The ephemeral seed is wiped after decapsulation.
2. **Key derivation** — `Crypto::SessionKey.derive_hybrid` calls HKDF-SHA256 over `ss_ephemeral || ss_host` with `salt = H2` to produce the transport key
3. **Transport session** — `Transport::Session` splits the transport key into two directional ChaCha20-Poly1305 keys via HKDF (SEND_INFO / RECV_INFO). Each direction has its own 32-bit counter for the nonce, and replaces its key by a one-way function of it every 32 records (`RATCHET_INTERVAL`), and once more on both directions right after authentication succeeds; the counter is never reset.
4. **Challenge-response auth** — `Authentication.server/client`: the server seals a 32-byte random challenge plus H2 to the client's `age1pq1` key via `Crypto::KemWrap` (X-Wing encap, then `Crypto::KDF` extract/expand into separate wrap and proof keys, ChaCha20-Poly1305 with a zero nonce used once). The client opens it, checks H2 with a constant-time comparison, and answers with an HMAC under the proof key (`Crypto::Transcript.auth_proof`). The server verifies it and returns a key confirmation over H2 MACed under a key derived from the transport key. Once the confirmation has gone out and been verified, both ends ratchet both transport directions (`Transport::Session#ratchet_post_auth`), so the initial keys live only for the authentication records and the confirmation MAC keys are wiped. Handshake messages have exact lengths, and every pre-auth read is capped at its message's maximum (auth requests and results are bounded, not fixed-size).
5. **Session setup + data channel** — `Session.client_setup` sends terminal parameters, or `Session.client_exec_setup` sends a command's argv, and the server reads them with `Messages.read_session_setup` / `Messages.read_exec_setup`; the server then forks via `UserSession.spawn_with_master` (shell) or `ExecSession.spawn_with_pipes` (command), raw LibC only post-fork, then two fibers proxy data between the child and the encrypted socket through `DataChannel` (`Server`) or `Writer` (`Client`), which serialise every write so the transport's counter and seal buffers have one writer.

On the data channel:

- **Padding.** Shell sessions pad records to `PAD_BUCKETS` (`send_padded`), command sessions to `EXEC_PAD_BUCKETS` (`send_exec`, and `send_bulk` for data read straight into a buffer). Above 4 KiB the exec buckets go in 4 KiB steps plus the 4-byte header, not doubling: doubling made large rsync uploads a third bigger.
- **Timing.** In shell sessions `Pacer` sends one smallest-bucket record per 20 ms tick while active, chaff when there is no data.
- **Rekey.** The client starts a fresh X-Wing exchange after 1 hour or 4 GiB (`Rekey::Policy`) and both ends mix the secret into their keys. A fiber that reads the socket must never wait for a write, so the rekey records are written by a fiber of their own.

### Key design constraints

**Post-fork child must use only raw LibC calls.** Crystal's GC is not fork-safe. `UserSession.spawn_with_master` builds all Crystal heap objects (strings, arrays) in the parent before `LibC.fork`, then the child only calls LibC functions (`setsid`, `ioctl`, `dup2`, `setgid`, `setgroups`, `setuid`, `chdir`, `execve`, `_exit`). The group list is resolved in the parent: `initgroups` allocates and calls the name service, so the child must not use it. Never add Crystal runtime calls in the child branch.

**Nothing may be sent after the session end.** A record the server never reads makes its close reset the connection, which loses output and the exit status. `Client::Writer` therefore drops every record once `TAG_SESSION_END` has gone out, and `Server::DataChannel` drops every record — data, rekey reply, heartbeat — once the exit code, the record the client stops reading at, has gone out.

**Calls that can hang go through `Server::Blocking`.** Name service lookups and reads under a user's home can block for as long as a directory service or network mount does, and would stall every session. They run on a bounded pool of helper threads, which must never touch a Crystal object.

**A wire change needs a new protocol version, unless that version has not been released yet.** Bump `PROTOCOL_VERSION` and the `age-terminal.org/vN/` labels in `src/util/constants.cr` together, and update README.md, PROTOCOL.md and SECURITY.md. An unreleased protocol version may absorb wire changes without a further bump; v11 was frozen at the `v0.8.0` release (commit `16d8979`), and v12 (the post-authentication ratchet, issue #119) is not released yet, so it may still absorb wire changes until the next release.

**No shelling out.** `src/` never uses `system()`, backticks, or `Process.run`. Specs may start the stock rsync, and `crystal build`, through `Process`. The server uses `LibC.execve` directly.

### Module responsibilities

| Module | Responsibility |
|--------|----------------|
| `Protocol::Framer` | Length-prefixed wire framing — `[4-byte BE length][payload]`. `read_message` takes a per-call cap and refuses a larger header before reading; `read_upto`/`read_exact` report short reads and clean EOF for the data channel. |
| `Protocol::Messages` | Pure codec — serialize/deserialize all protocol messages. No I/O. |
| `Protocol::Handshake` | Version exchange + X-Wing ephemeral key exchange and host proof. |
| `Protocol::Authentication` | Challenge-response auth over the encrypted transport. |
| `Protocol::Session` | Client-side terminal parameter or command argv exchange (term type, rows, cols, env, argv). |
| `Protocol::Transport` | `Session` holds two `Direction` objects and seals plain and padded records. Each `Direction` encrypts/decrypts with ChaCha20-Poly1305 using a monotonic counter nonce, ratchets and rekeys its key, and MACs the key confirmation. |
| `Protocol::RecordReader` | Reads and decrypts one data-channel record at a time, on both ends; unwraps padding and hands rekey records to the `Rekey` handler. |
| `Pacer` | Hides keystroke timing in shell sessions with paced records and chaff. |
| `Rekey::Client` / `Rekey::Server` | The in-session X-Wing exchange (request, reply, done): when to start, size and rate checks, and the point at which each direction switches keys. |
| `WriteLock` | Orders the writes of one session. `urgent` gets a rekey in ahead of a bulk sender; Crystal's `Mutex` is not fair and would starve it. |
| `Server::DataChannel` / `Client::Writer` | Serialise every write on a session (seal, then one frame write) under a `WriteLock`, so the counter and the shared seal buffers have a single writer; one per end. |
| `Crypto::PQKey` | X-Wing keys: `age1pq1` / `AGE-SECRET-KEY-PQ-1` parsing, generation, encoding and fingerprints; refuses classical keys. |
| `Crypto::KemWrap` | Seals a challenge to an X-Wing key (host or auth labels); separate wrap and proof keys; uniform error on open failure. |
| `Crypto::KDF` | HKDF extract and expand as separate steps. |
| `Crypto::SessionKey` | `derive_hybrid`: the transport key from both KEM secrets with H2 as salt. |
| `Crypto::Transcript` | H1 (relay binding), H2 (session hash), the host and auth proofs, and the key confirmation. |
| `Server::Connection` | Per-connection handler — orchestrates phases 1–5 and proxies both session kinds. Runs each connection in a fiber. |
| `Server::Listener` | Accepts connections, sets TCP keepalive, admits them through `ConnectionLimiter`, `AddressLimiter` and `PreAuthPool`, refuses penalized sources, and spawns a `Connection` fiber per client. |
| `Server::DataTags` | Maps one decrypted record tag to the PTY sink; testable without a socket. |
| `Server::AuthorizedKeys` | Parses `~/.age/authorized_keys` (one `age1pq1...` key per line, `#` comments; every line is validated before comparison) and enforces sshd-style ownership and permission rules. |
| `Server::UserSession` | Forks, drops privileges, applies rlimits, execs the user's shell. |
| `Server::ExecSession` | The same for a command: pipes, argv as a list, `LibC.execve` of the given path or a `PATH` entry. |
| `Server::ExecTeardown` | Exit-wait and kill state machine at session end (grace, SIGTERM, SIGKILL, abandon). |
| `Server::HostKey` | Long-term X-Wing key generation, loading and 0600 storage; caches the expanded key. |
| `Server::Blocking` | Pool of 16 helper threads with a 5 s timeout for calls that can hang; 4 helpers are reserved for local accounts. |
| `Server::LocalAccounts` | Reads `/etc/passwd` and `/etc/group` directly: decides who may use the reserved helpers, and supplies the fallback group list when the name service hangs. Never decides who may log in. |
| `Server::HangupWatcher` | Notices a client that left while nothing is reading its socket. |
| `Server::ProcessGroup` | The child's process group, signallable through a pidfd after the child was reaped. |
| `Server::Config` | Limits, deadlines and paths, plus `ConnectionLimiter`, `AddressLimiter` and `PreAuthPool`. |
| `Server::ConfigFile` / `Server::ArgParser` | The TOML config file (`-c`), read and parsed strictly, and the command line that overrides it. |
| `Server::SourceKey` / `Server::PenaltyBox` | Source grouping (IPv4 address, IPv6 prefix, /48 by default) and per-source penalties for connections that end unauthenticated or are refused by policy after authenticating; the `Listener` refuses penalized sources at accept. A full penalty table refuses new offences rather than dropping active penalties. |
| `Server::LogThrottle` | Rate-limits repeated log lines (listener refusals, per-connection and auth-attempt lines, account-policy refusal lines, refused `authorized_keys` files). |
| `Server::AccessPolicy` | `--allow-users`/`--allow-groups`/`--deny-users`/`--deny-groups`/`--no-root-login`, checked after authentication next to `AccountPolicy`. A session either policy refuses charges its source a penalty, so a policy-denied key holder cannot cycle refused connections without backoff. |
| `Server::AccountPolicy` | Refuses accounts with `nologin`/`false` shells, shadow expiry, locked passwords with `--no-locked-logins`, `/etc/nologin`, and restricted shells for command sessions. |
| `Server::Utmp` | utmp/wtmp records for PTY sessions (root, glibc x86_64 only; no-op elsewhere). |
| `Client::Connect` | Shared client setup: handshake, host key pinning (full key), transcript H2. |
| `Client::ArgParser` | The client command line, kept out of the entry point so its rules are testable. |
| `Client::Config` | Parsed client command line: host, port, username, identity, known_hosts and strict mode. |
| `Client::KnownHosts` | Pinned full server public keys (`~/.age/known_hosts`, `AGESH_KNOWN_HOSTS` override), 0600 and permission checks. |
| `Client::Identity` | X-Wing identity load/write with no-follow descriptor checks and 0600 storage; `Client::SafePath` (ownership and writable-directory checks) lives here. |
| `Client::Keepalive` | Client-side TCP keepalive tuning (15 s idle, 3 probes 5 s apart). |
| `Client::Failure` / `Client::Writer` | First-failure hand-off between proxy fibers; serialised writes. |
| `Client::SessionProxy` | The data channel of a shell session on the client: stdin, stdout and the exit status. |
| `CopyCLI` (`src/cli/copy_direct.cr`) | Direct copies: parses the rsync switches into the core's options, plans the direction, and runs the `openrsync-crystal-core` Sender or Receiver in this process over `SessionStream`. The far end is `age-cp --rsync-server ARGS` (or `--rsync-path`). |
| `CopyCLI::SessionStream` (`src/cli/copy_stream.cr`) | The core's IO over one command session: reads data records, writes TAG_DATA through `Client::Writer`, ends the session once. Single reader fiber. |
| `CopyCLI::TunnelReader` / `CopyCLI::CopyProgress` (`src/cli/copy.cr`, `copy_progress.cr`) | Data-record reader for the `age-cp` tunnel and proxy paths, and the single-line progress display. |
| `CopyServer` (`src/cli/copy_server.cr`) | The far end: runs the core's Server role over stdin and stdout, flushes, and exits with its status. |
| `Client::Terminal` | Raw mode, winsize queries, SIGWINCH → resize messages. |
| `Address` / `Args` | `[user@]host[:rest]` splitting and the port/option rules the CLI entry points share. |
| `Dumpable` | `prctl(PR_SET_DUMPABLE, 0)` at startup of all three binaries (Linux). |
| `Sanitize` / `Logger` / `Pipeline` | Peer text in log lines and terminals, level-filtered logging, and the read/write fiber split used by the copy path. |

### Testing

`spec/support/minitest_helper.cr` requires `minitest/autorun` (the weirdbricks fork of minitest) and the library, and defines `DuplexIO` (reads from one IO, writes to another) to simulate a bidirectional socket. Protocol tests wire client and server sides against each other, either through paired `DuplexIO` over a `UNIXSocket.pair` or with the real entry points (`spec/protocol/protocol_flow_spec.cr`). `Server::Config` is easy to construct with short limits for specs that exercise deadlines and limiter behaviour. Run with `crystal spec` or `just spec`.

Copy specs: `spec/support/copy_helpers.cr` runs an agesh server in-process, and the far end of the end-to-end copies is this spec binary in `age-cp --rsync-server` mode. Those cases skip visibly when the user's thread count leaves no room under RLIMIT_NPROC (1024, counted per user).

Ameba must stay clean with no rule exclusions (`just lint`, or `.githooks/pre-commit`, enabled with `git config core.hooksPath .githooks`).
