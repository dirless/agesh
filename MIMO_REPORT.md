# agesh — Full Code Review

**Scope:** all of `src/` (~2.9k LOC) and `spec/` (~0.7k LOC)
**Baseline:** 43/43 specs pass on Crystal 1.22.3 (x86_64-linux)
**Focus:** bugs, security, performance, code quality

Every finding below was verified by reading the code and, where the
behavior depends on stdlib/runtime semantics, checked against the
installed Crystal 1.22.3 sources or reproduced with `crystal eval`.

Severity legend: **Critical** = security break or data corruption;
**High** = likely crash/hang/wrong behavior in normal use;
**Medium** = edge cases, robustness, defense in depth; **Low** = polish.

---

## Critical

### C1. Authentication is not bound to the handshake — an active MITM relay can take over the session

- `src/protocol/authentication.cr:34-48` (client), `:86-107` (server)
- `src/crypto/auth_wrap.cr:22-26`, `src/protocol/handshake.cr:28-30, 57-60`

The proof of key possession is the raw decrypted challenge
(`response = Messages.write_auth_response(decrypted)`, server compares
`constant_time_eq(response, challenge)`). Nothing binds it to the
handshake transcript or the transport keys; `AuthWrap`'s HKDF salt is
only `(wrap ephemeral || recipient pub)`.

An attacker running a TCP relay performs two independent handshakes
(transport key K1 with the client, K2 with the server) and re-encrypts
every message between the legs. The AGE-wrapped challenge is forwarded
unchanged (it is encrypted to the client's public key), the client
returns the plaintext challenge, and the attacker forwards that to the
server. Auth succeeds on the server and the attacker holds both
transport sessions — full read/write control of an authenticated remote
shell (inject commands, rewrite output). This defeats the entire
authentication design.

**Fix:** bind the proof to the session. Both sides already know
`client_eph_pub` and `server_eph_pub`; compute
`transcript = H(client_eph_pub || server_eph_pub)`, put `H(transcript)`
in the wrapped plaintext (so the client confirms the server sees the
same session) and make the response `H(challenge || transcript)` (or a
MAC under a key derived from the transport key) that the server
re-derives and compares. A relaying MITM has two different transcripts,
so at least one leg fails. (A Noise-style signed handshake is stronger.)

### C2. Forked children inherit every server fd — cross-user terminal/session hijacking

- `src/util/libc_ext.cr:53-54` (`posix_openpt(O_RDWR)`, no `O_CLOEXEC`)
- `src/server/exec_session.cr:36-41` (`LibC.pipe` ×3, no cloexec)
- `src/server/exec_session.cr:54-65`, `src/server/user_session.cr:49-52`
  (children close only their own 3-4 fds)

Crystal sets cloexec on its own sockets/pipes, but fds created here via
raw LibC are never marked close-on-exec, and neither child closes
foreign fds before `execve`. Since the server runs as root and forks per
session, every user's shell/command inherits the **PTY masters of all
concurrent sessions** and the pipe ends of concurrent exec sessions. Any
authenticated user can read another user's terminal output and inject
keystrokes (e.g. via `/proc/self/fd/N`), and can read/inject another
user's rsync streams. Cross-user session hijacking.

This also causes H5: the shell inherits its *own* `master_fd`, so
closing the master at teardown never delivers SIGHUP.

**Fix:** create these fds with `O_CLOEXEC` (`posix_openpt(O_RDWR |
O_NOCTTY | O_CLOEXEC)`, `pipe2(.., O_CLOEXEC)` or `fcntl(F_SETFD,
FD_CLOEXEC)` right after creation), and close all fds > 2 in the child
before `execve` (`close_range` loop).

### C3. Null-terminated string parsing keeps the NUL — every client env var is silently dropped

- `src/protocol/messages.cr:131, 137-138` (session setup), `:187, 191-192`
  (exec setup)

`IO#gets('\0')` returns the string **including** the delimiter
(verified: `gets('\0')` on `"ab\0cd\0"` → `"ab\u0000"`). So `term_type`,
`command`, and every env key/value carry a trailing NUL byte
(`read_auth_request` at `messages.cr:47-49` strips it manually; these
parsers forgot).

Worst consequence: env entries are joined as `"#{k}=#{v}"` in
`user_session.cr:121`, so `KEY=VALUE` becomes the C string
`"KEY\0=VALUE\0"` = `"KEY"` — the variable and its value are silently
lost at exec time. `TERM` and `command` survive only by accident
(C-string truncation at the embedded NUL in `execvp`/envp).

**Fix:** `reader.gets('\0', chomp: true)` (verified returns `"ab"`) or
strip the last byte. Add round-trip specs (see L-tests; there is no
`messages_spec.cr` at all, which is why this shipped).

---

## High

### H1. Client write path has no serialization — SIGWINCH races the stdin fiber

- `src/cli/client.cr:109` (stdin fiber), `:129-134` (SIGWINCH trap),
  `:158-163` (`send_resize`), `:165-167` (`send_end`)
- Invariant documented at `src/protocol/transport.cr:87-91`
- The server honors it via `src/server/data_channel.cr:11-17` (mutex)

`Transport::Session#send_frame` mutates one shared `@seal_out`/counter
and returns a slice aliasing it; writers must serialize. The interactive
client has a second writer (the signal handler) with **no mutex**. While
Fiber 1 is suspended mid-`io.write`, the trap rebuilds a frame in the
same scratch bytes and its write interleaves on the socket: torn frames,
framing corruption, and records reaching the wire out of counter order →
server-side Poly1305 failures for everything after. A terminal resize
during output kills the session. (Under `--threads` this is a true data
race, including on the nonce counter.)

**Fix:** wrap client sends in a `Mutex` exactly like `DataChannel`
(`mutex.synchronize { Framer.write_frame(socket, transport.send_frame(...)) }`).

### H2. Client-controlled `rows`/`cols` overflow in the post-fork child

- `src/server/user_session.cr:46-47`, `src/util/libc_ext.cr:80-84`
- Values from `src/protocol/messages.cr:132-133` via
  `src/server/connection.cr:54, 64-66` and `:311-317` (resize)

`rows.to_u16` is a checked conversion: any wire value > 65535 raises
`OverflowError` — **inside the forked child** (for session setup), i.e.
exception machinery and GC activity in a non-fork-safe process. Exactly
the forbidden "Crystal runtime call after `LibC.fork`". On the resize
path the same raise escapes the fiber's `rescue IO::Error` and kills the
session (see H4).

**Fix:** clamp/convert to `UInt16` in the parent before fork and in
`handle_resize`; reject absurd sizes in `read_session_setup`.

### H3. Exec mode never applies the built environment; the `execve` fallback is dead code

- `src/server/exec_session.cr:72-75` (`envp` built at `:29`)

`LibC.execvp` is tried first, but `execvp` uses the **server process's
`environ`**, not `envp` — so `HOME/USER/TERM/LANG/PATH` and client env
are ignored whenever it succeeds (the normal case). The `execve`
fallback receives a bare command name and cannot resolve `PATH`, so it
always fails to `_exit(127)`. Commands (including `rsync --server` used
by `agesh copy`) run with the daemon's environment.

**Fix:** resolve the executable path once in the parent and call only
`execve(full_path, c_argv, envp)`, or do the PATH search in the child
with plain `execve` calls.

### H4. Proxy/pump fibers rescue only `IO::Error` — protocol errors hang the client in raw mode

- `src/cli/client.cr:114-126` (Fiber 2), `:98-111` (Fiber 1, no rescue)
- `src/cli/copy.cr:301-313`, `:316`
- `src/server/connection.cr:143` and `:239`

`RecordReader#next` → `recv_record` raises `AgeSh::Error` (short record,
tag failure, decrypt failure), which is not `IO::Error`. In Crystal 1.22
an unhandled exception in a `spawn` block kills only that fiber, so:

- client: Fiber 2 dies without `done.send`, Fiber 1 parks on `stdin.read`
  (a raw TTY never EOFs), main blocks on `done.receive` forever —
  terminal stuck in raw mode with ISIG disabled, Ctrl-C useless;
- `age-cp`: the consumer skips `result_ch.send`, main blocks forever,
  rsync hangs;
- server: "Unhandled exception in spawn" backtraces + teardown leaks (H5).

**Fix:** `rescue IO::Error, AgeSh::Error` (or `rescue ex`) in all proxy
fibers, and `ensure done.send(nil) rescue nil`; put `result_ch.send` in
an `ensure`.

### H5. PTY session teardown can wedge and leak a shell per disconnect

- `src/server/connection.cr:148-159`

After the first `done.receive`, teardown does `pty_io.close;
socket.close_read` — but `close_read` is `shutdown(SHUT_RD)`, which does
not unblock a fiber stuck in `Framer.write_frame`. The second
`done.receive` then blocks forever, `ensure` never runs, and
`UserSession.wait` blocks too, because the shell (holding the inherited
master fd, C2) never receives SIGHUP when the master is closed. A client
that stops draining its socket leaks the shell, PTY, socket and fibers.

**Fix:** close the whole `socket` (so pending writes fail), fix C2 so
master close causes hangup, and bound `UserSession.wait` (kill the
process group after a grace period).

### H6. User shells and commands inherit SIGPIPE ignored

- `src/cli/server.cr:23-24` (redundant with Crystal's own ignore),
  children at `src/server/user_session.cr:59`, `src/server/exec_session.cr:73-74`

Ignored dispositions survive `execve`, so every user program runs with
`SIG_IGN` for SIGPIPE: `yes | head`, `find | head`, `git | head` get
EPIPE instead of dying, producing write-error noise or infinite loops.
sshd resets signals to `SIG_DFL` before exec.

**Fix:** reset `SIGPIPE` (and any other touched dispositions) to
`SIG_DFL` in both children before `execve` (LibC-only call).

### H7. `command.join(" ")` destroys argv boundaries

- `src/cli/copy.cr:80`; server re-splits at `src/server/exec_session.cr:113-141`

rsync's `--server` argv (e.g. `["rsync","--server",".","/tmp/my dir"]`)
is joined into one string and re-tokenized on the server, so remote paths
containing spaces/quotes/newlines silently corrupt the command line.

**Fix:** send argv as a structured list (extend the exec-setup message),
or shell-quote each token per the server's `parse_argv` rules.

### H8. Tunnel/direct mode detection misroutes plausible command lines

- `src/cli/copy.cr:44-49`

Deciding on whether the *last* operand contains `:` breaks: trailing
flags (`age-cp src host:dst -v` → tunnel to host "src"), remote paths
containing `:` (misrouted to direct mode), and a missing `:dest` (spurious
connection attempt instead of a usage error). All silent.

**Fix:** decide on the first non-flag operand, or detect rsync
explicitly, and error out otherwise.

### H9. Malformed window-resize frames kill the session

- `src/server/connection.cr:311-317`, `src/util/libc_ext.cr:80-84`

A <8-byte resize payload raises `AgeSh::Error`; rows/cols > 65535 raise
`OverflowError` in `to_u16` — both escape the fiber's `rescue IO::Error`
(H4). One tampered or buggy frame tears the session down.

**Fix:** clamp to `UInt16` ranges and ignore/log malformed resize frames
instead of raising.

---

## Medium

### Robustness / protocol

- **M1 Truncation looks like clean success.** `Framer.read_exact`
  returns false mid-record and `RecordReader#next` treats
  `length == 0 || > MAX_RECORD_SIZE` as end-of-stream
  (`framing.cr:58-66`, `record_reader.cr:21`, duplicated at
  `connection.cr:291-296`, `copy.cr:366-374`). `age-cp` then reports
  **exit code 0** for a truncated transfer (`copy.cr:351`). Distinguish
  clean EOF (no bytes of a new frame) from mid-frame EOF, and treat
  oversize lengths as protocol errors.
- **M2 `Age::Error` leaks** from `AuthWrap.unwrap` and `Direction#encrypt`
  although the API promises `AgeSh::Error`
  (`authentication.cr:34`, `transport.cr:38-50`); client rescues only
  `AgeSh::Error`/`Socket::Error` (`client.cr:76-80`) → backtrace crash on
  a tampered wrapped challenge. Wrap consistently.
- **M3 `challenge_data[0]` raises `IndexError`** on an empty decrypted
  payload during auth (`authentication.cr:27`); use `[0]?` or check size.
- **M4 Session/exec parsers accept malformed input** and leak
  `IO::EOFError` (`messages.cr:126-141, 182-195`): missing terminators are
  silently accepted (`gets('\0')` returns the partial string), truncated
  integer fields raise the wrong error type, `env_count` is trusted
  (up to 65535 iterations on exhausted input), duplicate keys silently
  overwrite. Validate remaining lengths; raise `Error` on any violation.
- **M5 No read/connect deadlines anywhere**, and the accept loop is
  unbounded (`cli/server.cr:28-44`, `client.cr:49`, `copy.cr:85`) —
  cheap slowloris/fiber/fd exhaustion DoS, and half-open connections hang
  clients forever. Set `read_timeout`/`connect_timeout` per phase and cap
  concurrent connections.
- **M6 `build_env`'s C strings are kept alive only by conservative-GC
  luck.** The comment says `entries` keeps them alive, but `entries` is a
  local that dies when the method returns; `envp` holds raw pointers into
  collectable strings (`user_session.cr:119-124`). Return
  `{Array(String), Array(Pointer(UInt8))}` and hold the strings until
  `execve`.
- **M7 NULL `pw_dir` skips the authorized_keys check entirely.** The key
  resolver's `nil` doubles as the testing bypass
  (`connection.cr:14-20` + `authentication.cr:78-84`) — any client key
  authenticates for such accounts. Make `nil` impossible from the
  production resolver (explicit `:deny` or a guaranteed-missing path).
- **M8 Exec teardown hangs on inherited pipes.** Exit code is sent only
  after both pumps see EOF; a grandchild holding stdout/stderr keeps them
  open forever → leaked fibers and a hanging client
  (`connection.cr:199-211`). Reap the child as it exits and close the
  read ends / kill the process group.
- **M9 `session_ready(true)` is sent before the spawn can fail**
  (`connection.cr:57-70, 100-107`) — the client is told "ready" and then
  gets EOF on `fork`/`open` failure. Send ready after spawn, or send an
  error frame.

### Client / CLI

- **M10 Keygen creates the secret key world-readable, then chmods it**
  (`client.cr:250-251`); `~/.age` is 0755. Use
  `File.new(path, "w", perm: 0o600)` and `Dir.mkdir_p(..., mode: 0o700)`.
- **M11 Invalid/overflowing `-p` values silently fall back to the
  default port** (`client.cr:210, 235`, `copy.cr:196, 426`,
  `cli/server.cr:58-59`). Error on unparseable/out-of-range (1..65535) or
  missing values.
- **M12 `--debug` is stripped from the remote command too** (`copy.cr:30`,
  before the `--` split) — post-`--` arguments must be forwarded verbatim.
- **M13 `--rsh` string built with unquoted interpolations**
  (`copy.cr:136`) — identity/executable paths with spaces break rsync's
  child invocation.
- **M14 `parse_direct_destination` splits on the first `@` anywhere**
  (`copy.cr:234-237`); only `@` before the first `:` is a user separator —
  `host:/tmp/a@b` currently fails. Same class: IPv6 literals are mangled
  by colon-splitting (`client.cr:234-236`, `copy.cr:238`).
- **M15 Identity-file error paths raise bare exceptions** with no rescue
  (`client.cr:31-44`, `copy.cr:58-78`) → backtrace instead of a clean
  message; key prefix match should be case-insensitive; the loader is
  duplicated in both binaries.
- **M16 `command_exists?` pre-check tokenizes differently than
  `parse_argv`** (`connection.cr:91-97` vs `exec_session.cr:113-141`):
  quoted/tab-separated commands falsely rejected, empty commands pass and
  fail after "ready", and the access check runs as root, not the target
  user.
- **M17 Linux-only ioctl/termios constants** (`libc_ext.cr:30-35`) — on
  macOS/BSD the winsize ioctls silently fail (client stuck at 24x80),
  `VTIME` clobbers the wrong slot (`VKILL`), `prctl` won't link. Use
  per-platform values.

---

## Low

- Raw mode misses `IEXTEN` (and other `cfmakeraw` flags): LNEXT Ctrl-V /
  VDISCARD Ctrl-O eat keystrokes locally (`client/terminal.cr:21-25`).
- `on_terminate` always `LibC._exit(0)` — abnormal termination reported as
  success; SIGQUIT not covered (`client/terminal.cr:39`).
- `ptsname` is not thread-safe and its result unchecked
  (`libc_ext.cr:67`, also `user_session.cr`-adjacent `PTY.allocate`) —
  use `ptsname_r`, check NULL. Concurrent sessions can cross paths.
- Post-fork children still call a few allocation-free Crystal methods
  (`drop_privileges`, `String#empty?`, `close_extra_fd`) — benign today
  but the same class as H2's `to_u16`; hoist to the parent
  (`user_session.cr:55,57`, `exec_session.cr:63-70`).
- fd leaks on error paths: `slave_fd` on fork failure
  (`user_session.cr:31-35`), pipe fds on partial spawn failure
  (`exec_session.cr:39-44`).
- `chdir` result unchecked (silently starts in the server's cwd) and no
  `umask` in children (`user_session.cr:57`, `exec_session.cr:70`);
  privilege-drop failures `_exit(1)` with no diagnostics
  (`user_session.cr:72-78`).
- `AuthorizedKeys`: `File.exists?`-then-read TOCTOU, dead/unused `parse`,
  raw-string key comparison misses non-canonical but valid keys
  (`authorized_keys.cr:9-37, 49`).
- `Crystal::System::SignalChildHandler` is `:nodoc:` internal API
  (`user_session.cr:88-90`) — works on 1.20+, but pin or vendor a reaper.
- No `--` end-of-options; leading-`-` filenames/hosts unusable
  (`copy.cr:36-37`, `client.cr:181`). Version flags inconsistent between
  binaries (`-v` anywhere in `client.cr:13`; STDERR vs STDOUT in
  `copy.cr:8,18`). `LibC.signal(SIGPIPE, SIG_IGN)` is dead code
  (`copy.cr:88-89`).
- Doc/comment inaccuracies: `framing.cr:27-35` (wrong offset contract,
  no bounds check), `transport.cr:8` ("2^32 records" — actually 2^32−1),
  `user_session.cr:119` and `exec_session.cr:72` (see H3/M6).
- Duplication: record-read loop ×3 (`record_reader.cr:16-27`,
  `connection.cr:285-308`, `copy.cr:366-375`), `TunnelReader` ≅
  `RecordReader` (`copy.cr:325-376`), `read_socket_record` ×2,
  `send_end` ×2, three near-duplicate arg parsers with differing bugs
  (`client.cr:200-225`, `copy.cr:188-213, 418-441`), child-bootstrap ×2
  (`user_session.cr:37-60`, `exec_session.cr:46-75`). Parse helpers call
  `LibC.exit`, making them untestable.
- Dead code: `Session.server_setup`/`server_exec_setup`
  (`session.cr:31-43, 66-78`) reimplemented inline in `connection.cr`;
  `Messages.read_version`'s `reserved` byte; `AuthorizedKeys.parse`.
- `agesh.cr` requires the whole other half of the program into each
  binary (bloat/attack surface).

---

## Performance

The expected hot spots do not exist. The steady-state data path is
allocation-free (recycled `Pipeline` windows, reusable seal scratch,
preallocated record buffers), writes once per ≤64 KiB record with
`tcp_nodelay`, and never reads per-byte. Remaining items are minor:

- **P1 (low)** one extra memcpy per chunk: `payload.copy_to(inner[1, ..])`
  in `transport.cr:127`, and the client reads stdin into a flat buffer
  only to copy it again (`client.cr:99-108`). Reading into a buffer with
  1 byte of headroom for the tag would remove both.
- **P2 (info)** `Pipeline` holds 8 × 64 KiB per window (~1 MB per
  `age-cp`) — acceptable and documented.
- **P3 (real risk is resource exhaustion, not throughput)** — the missing
  timeouts/connection caps (M5) matter far more than any memcpy.

No string concatenation in hot loops, no unbounded buffering, and
`Pipeline`'s flow control is sound (no channel/fiber leak or deadlock).

---

## Test gaps (43 specs pass, but the riskiest code is untested)

- **No `messages_spec.cr` at all** — a single round-trip spec would have
  caught C3. No `session_spec.cr` either.
- `handshake_spec.cr`/`authentication_spec.cr` never call the real
  `Handshake.*`/`Authentication.*` entry points, so none of the error
  branches (M3, unauthorized key, malformed challenge) are exercised.
- Missing: framing oversize rejection, `send_frame` payload-too-large,
  tampered/short records, counter exhaustion, malformed resize (H9),
  oversized rows/cols (H2), exec env propagation (H3 — one env assertion
  would catch it), child fd hygiene (C2), `authorized_keys` parsing,
  `connection` tag dispatch/teardown, `terminal` raw-restore paths, the
  copy mode-detection dispatch (H8) and TunnelReader EOF/exit semantics
  (M1).

---

## What was checked and found sound

- **Nonce/counter handling:** distinct HKDF keys per direction
  (SEND_INFO/RECV_INFO), consistent role mapping, strictly increasing
  per-direction counter with a hard stop before wraparound, fresh
  ephemeral X25519 per session — no cross-session nonce reuse.
  Replay/reordering reliably fails the Poly1305 check.
- **Unbounded allocation from length fields:** every length is capped at
  `MAX_RECORD_SIZE` before allocation; the scratch sizing
  (`MAX_RECORD_SIZE = 1 + MAX_PAYLOAD_SIZE + TAG_SIZE`) is exact.
- **Unauthenticated length prefix** is safe beyond the EOF-ambiguity
  issue (M1): any modification desynchronizes the AEAD stream and fails
  authentication.
- **X25519 low-order points** are rejected by `age-crystal`
  (all-zero shared secret check).
- **Post-fork LibC-only rule** is upheld everywhere except H2's
  `to_u16` (and the benign Low items); no `system()`/`backticks`/
  `Process.run` anywhere; `execve` used directly.
- **Privilege-drop ordering** (`setgid` → `initgroups` → `setuid`) is
  correct; `O_NOCTTY` on the slave open is correct and well-reasoned.

---

## Suggested fix order

1. **C2** fd cloexec/close-from — cross-user hijack, one-line-ish fix.
2. **C3** `gets('\0', chomp: true)` — env corruption, plus add
   `messages_spec.cr`.
3. **C1** bind auth to the handshake transcript — needs a small protocol
   change but defeats the whole point of authentication otherwise.
4. **H1/H4** client write mutex + broaden fiber rescues — cheap, fixes
   the everyday hang/teardown bugs.
5. **H2/H9** clamp winsize in the parent; **H3** exec env; **H5** teardown;
   **H6** SIGPIPE reset.
