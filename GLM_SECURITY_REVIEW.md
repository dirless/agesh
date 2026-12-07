# Security Review: agesh

**Date:** 2026-12-06
**Scope:** Full repository (`src/`, `spec/`, `justfile`, CI workflows, docs)
**Method:** Three parallel reviews (cryptography, server/process security, client/wire protocol/repo hygiene), with the highest-severity findings independently re-verified by reading the cited code.

**Overall verdict:** The transport layer (AEAD record encryption, nonce construction, key split) and the fork/exec privilege machinery are solid. However, the authentication design is broken at both ends of the protocol: the server cannot distinguish a key holder from anyone who read a plaintext message, and the client cannot distinguish the real server from an active impostor. Both require protocol redesign, not patching.

---

## Critical

### CRIT-1: Authentication bypass - the auth proof requires no secret key

- **Where:** `src/protocol/messages.cr:53-58` (challenge serialized in plaintext), `src/protocol/authentication.cr:113` (server sends it), `src/protocol/authentication.cr:122` (verification), `src/crypto/transcript.cr:25-35` (proof definition)
- **Verified:** Yes, re-verified independently.

The server verifies `response == SHA256(challenge || transcript)`, but the challenge is sent **in the clear** in the same message that carries its encrypted copy (`write_auth_challenge(challenge, ephemeral_pub, wrapped)`), and the transcript is `SHA256(client_eph_pub || server_eph_pub)` over wire-visible values. The proof is a plain unkeyed SHA-256 over public data.

A client that never calls `AuthWrap.unwrap` can read the plaintext challenge, hash it with the transcript, and pass verification. It only needs:

1. A username, and
2. An authorized pubkey string (both public values; the authorized-keys check at `authentication.cr:100` only string-matches, the keyholder is never proven).

The entire X25519 + HKDF + ChaCha20-Poly1305 wrap is decorative from the server's perspective.

**Fix:** Do not send the challenge in the clear. Make the response a keyed proof over the *unwrapped* material (e.g. `HMAC(transport_key, challenge || transcript)`), so only a party holding the AGE secret key can produce it.

### CRIT-2: No server authentication - the connection is MITM-able

- **Where:** `src/protocol/handshake.cr:9-36` (anonymous X25519 exchange), `src/protocol/authentication.cr:14-66`
- **Verified:** Yes, two reviewers independently.

The handshake is an unauthenticated ephemeral X25519 exchange. The client never verifies any server long-term identity: no host key, no known-hosts, no pinning. An active attacker can terminate the handshake themselves, run the auth flow (wrapping a challenge to the client's public key is possible for anyone; only unwrapping needs the secret), and return a successful `MSG_SESSION_READY`. The client then sends env, terminal input, exec argv, and everything typed into the fake shell - including passwords - to the attacker.

The transcript binding genuinely defeats a *splicing relay* (the client's proof over its own leg's transcript would fail on the server's leg), but it does nothing against direct server impersonation. This is honestly disclosed in `SECURITY.md:45-47` but absent from the README's security section (see LOW-10).

**Fix:** Server host-key verification (pin on first use or a known-hosts file), plus an explicit key-confirmation MAC binding the derived keys to the handshake. A Noise IK-style handshake would resolve CRIT-1 and CRIT-2 together.

---

## High

### HIGH-1: Cross-user impersonation when the server is not root

- **Where:** `src/server/user_session.cr:103`
- **Verified:** Yes, re-verified independently.

`drop_privileges` returns immediately unless `getuid == 0`, with **no check that the server's uid/gid match the target user**. A non-root server (say, running as `alice`) that can read another user's `authorized_keys` file will happily spawn that user's shell *as `alice`*: key-holder `bob` gets a shell as the wrong account. The comment claims "no-op when the server is already the target user" but the code never verifies it.

**Fix:** In the non-root path, verify `getuid == user_info.uid && getgid == user_info.gid` and `_exit(1)` otherwise.

### HIGH-2: `getpwnam` is not thread-safe but is called concurrently

- **Where:** `src/server/user_session.cr:202-210`, called from `src/server/connection.cr:19` and `:27`

`getpwnam` returns a pointer into a static buffer. Called concurrently from Crystal's multi-threaded scheduler, a race between two connections' lookups can return another user's home/shell/uid. At `connection.cr:27` the racy struct feeds `uid`/`gid` into the forked child, so under load a user can be spawned as the wrong uid.

**Fix:** Use `getpwnam_r` (reentrant), or serialize lookups behind a mutex.

### HIGH-3: `UInt32#to_i32` overflow on hostile frame length bypasses error handling

- **Where:** `src/protocol/record_reader.cr:28` (converts before the size check on line 30)
- **Verified:** Yes, with a test program against the local Crystal compiler.

A 4-byte header of `FF FF FF FF` makes `.to_i32` raise `OverflowError` before the intended `Error.new("Frame too large")`. On the client this escapes the `rescue ex : AgeSh::Error / Socket::Error / IO::TimeoutError` handlers at `src/cli/client.cr:77-85`, so the client dies with an unhandled-exception backtrace instead of a one-line error (the terminal is still restored via `Terminal.raw`'s ensure). The server survives via its blanket fiber rescue (`src/server/connection.cr:209`). The existing spec (`spec/protocol/record_reader_spec.cr:82`) only covers an in-range oversized length - this is a pre-auth parser reachable from the network.

**Fix:** Decode as `UInt32`, compare against `MAX_RECORD_SIZE` *before* converting to `Int32`.

---

## Medium

| # | Finding | Where |
|---|---------|-------|
| MED-1 | No ownership/permission validation of `authorized_keys` or its parent dirs (no sshd `StrictModes` equivalent). On a world/group-writable home or `.age` dir, a local user can plant a key and log in as that user. | `src/server/authorized_keys.cr:21` |
| MED-2 | No rlimits on session children (`RLIMIT_AS`, `RLIMIT_CPU`, `RLIMIT_NPROC`): any authenticated user can fork-bomb or memory-exhaust the machine with inherited unbounded root rlimits. | `src/server/user_session.cr:57-90`, `src/server/exec_session.cr:75-107` |
| MED-3 | The 30s `read_timeout` is per-read, not a phase deadline: an unauthenticated slowloris trickling one byte per <30s holds a connection slot indefinitely; 64 such connections (`MAX_CONNECTIONS`) lock out all legitimate users. | `src/cli/server.cr:57`, `src/server/config.cr:7` |
| MED-4 | Transcript omits protocol version, username, and claimed pubkey; no explicit key-confirmation MAC (`HMAC(transport_key, transcript)`). Identity is not cryptographically bound to the session. Largely subsumed by CRIT-1/2 but must be fixed in any redesign. | `src/crypto/transcript.cr:12`, `src/protocol/handshake.cr` |
| MED-5 | Client-supplied env is merged *over* the trusted base with no whitelist: the client can override `HOME`, `PATH`, `USER`, `LOGNAME`, `SHELL` and set `LD_PRELOAD` etc. Same-user so not privilege escalation, but it spoofs identity vars for audit/tooling. Verified. | `src/server/user_session.cr:142-155` |

---

## Low

| # | Finding | Where |
|---|---------|-------|
| LOW-1 | No permission check on the identity file: `~/.age/identity` is read with no warning when group/world-readable; ssh and age both warn/refuse. | `src/client/identity.cr:31-49` |
| LOW-2 | `keygen -f` overwriting a pre-existing 0644 file: the perm argument applies only at creation, so the new secret is written under the old mode until the subsequent `chmod`. | `src/cli/client.cr:280-283` |
| LOW-3 | Raw-mode signal-trap window: TERM/HUP/INT/QUIT traps install only *after* `tcsetattr`, so a fatal signal in that window leaves the tty raw. Also `restore` uses `TCSANOW` instead of `TCSAFLUSH`, so typed-ahead raw input spills into the parent shell after exit. | `src/client/terminal.cr:26-36, 89` |
| LOW-4 | SIGWINCH fiber can run after socket close post-session; benign (Writer mutex + swallow-all rescue) but the bare rescue hides real handler bugs. | `src/cli/client.cr:134-148` |
| LOW-5 | Untrusted strings built without UTF-8/control-char validation: hostile (or MITM'd) server messages echo into the client's terminal enabling ANSI escape injection; unauthenticated username enables newline/CRLF log forging on the server's stderr audit trail. | `src/protocol/messages.cr:105, 157`, `src/cli/client.cr:81-82`, `src/protocol/authentication.cr:83` |
| LOW-6 | `initgroups` is called in the child after `LibC.fork` in a multi-threaded parent; it allocates, so a malloc arena lock held by another scheduler thread can deadlock the child. Fork-safety hazard beyond the otherwise LibC-only discipline. | `src/server/user_session.cr:106` |
| LOW-7 | Raw `ex.message` (errno strings, PTY slave names, internal paths) relayed to the client in `session_ready` failure frames. | `src/server/connection.cr:85, 129, 149` |
| LOW-8 | README security claims (`README.md:3-5, 57-63`) present a strong posture (constant-time compares, transcript binding, replay counters) without mentioning the server is never authenticated - the one caveat that matters most is only in SECURITY.md. | `README.md` |
| LOW-9 | Unverified supply chain in the static build: `gmp-6.3.0.tar.xz` fetched with `wget` from ftp.gnu.org with no checksum verification; unpinned `crystal:latest-alpine` image. (CI itself is properly pinned by SHA.) | `justfile:86-89` |
| LOW-10 | Per-IP fairness absent from the global 64-slot connection limiter: one source can monopolize the server, though each refusal is cheap. | `src/cli/server.cr:45-49` |

## Info

| # | Finding | Where |
|---|---------|-------|
| INFO-1 | Empty `pw_dir` leaves the child in the **server's** cwd (leaks server cwd to the session user; permissions still enforced). | `src/server/user_session.cr:40, 83` |
| INFO-2 | `resolve_path` can return a relative `program` valid in the server's cwd, but the child chdirs to the user's home before `execve` - check/exec mismatch (worst case a surprise exec of the user's own homedir binary). | `src/server/exec_session.cr:138-139` |
| INFO-3 | `PR_SET_PDEATHSIG` is set after `fork`, so parent death in the fork-to-prctl window leaves an orphaned session child. | `src/server/user_session.cr:40, 61` |
| INFO-4 | `kill(-pid, ...)` after the grace window can theoretically hit a recycled pgid (very small race, signals only). | `src/server/exec_teardown.cr:132-135` |
| INFO-5 | Authorized-keys match is not constant-time; acceptable since public keys are not secrets. Bech32 decode-compare handles case differences correctly; no duplicate-key hazard. | `src/server/authorized_keys.cr:25-26` |
| INFO-6 | Key material (`secret_bytes`, bech32 secret string) lives in GC-managed memory for process lifetime with no zeroization - unavoidable in Crystal. No passphrase-protected identities supported, so the private key must sit unencrypted on disk. Verified no key material reaches logs. | `src/client/identity.cr:17, 62-67` |
| INFO-7 | Lenient trailing-byte parsing: `read_version`, `read_auth_response` etc. accept over-length messages and ignore the tail. No memory-safety impact (all slices bounds-checked) but weak hygiene for a pre-auth parser. | `src/protocol/messages.cr:10-14, 83-87` |
| INFO-8 | Recv counter is consumed before the tag check, so one tampered/replayed/dropped record permanently desynchronizes the session. Fail-closed, correct by design, documented here for awareness. | `src/protocol/transport.cr:59-81` |
| INFO-9 | Version exchange fails closed on mismatch (no downgrade window), but the version byte is not transcript-bound - matters only once CRIT-2 is fixed. | `src/protocol/handshake.cr:16, 44` |
| INFO-10 | `--mcpu native` in `release_flags` makes `just build` binaries CPU-specific to the build machine; documented only for static targets. | `justfile:13` |
| INFO-11 | No fuzzing of the wire parser - this is how HIGH-3 escaped the existing specs. CI is otherwise solid: pinned actions, warnings-as-errors, spec matrix, dependabot, shard.lock pinning. | `.github/workflows/`, `spec/` |

---

## Verified as correct (non-findings)

- **Directional key split** (`src/protocol/transport.cr:100-113`): client-send key == server-recv key and vice versa via distinct HKDF info strings; identical counters under different direction keys cannot collide. Empty HKDF salt over an already-uniform 32-byte key is RFC 5869-conformant.
- **Nonce construction** (`src/protocol/transport.cr:32-37`): 8 zero bytes + 4-byte BE counter, fresh key per session per direction - no zero-nonce or reuse hazard. `AuthWrap`'s all-zero nonce (`src/crypto/auth_wrap.cr:11, 29`) is safe for the same reason AGE uses it: a fresh ephemeral keypair per wrap yields a unique key.
- **Counter overflow** (`src/protocol/transport.cr:33`): exhaustion raises instead of wrapping.
- **Replay/reorder**: receiver-side counter nonces mean any replayed or reordered ciphertext fails the tag. Replay is not possible.
- **HKDF domain separation** (`src/util/constants.cr:37-39`, `src/crypto/session_key.cr:17-21`, `src/crypto/auth_wrap.cr:23-27`): distinct info strings for transport/send/recv/auth-wrap; salts bind both ephemeral pubs, matching the AGE recipient stanza construction.
- **Constant-time comparisons**: hand-rolled `constant_time_eq` in `authentication.cr:137-142`; the Poly1305 tag is verified before any plaintext is released.
- **Small-subgroup defense**: `Age::X25519.shared_secret` rejects an all-zero shared secret.
- **Fork-safety discipline**: all heap allocations and string-to-C conversions happen in the parent before `LibC.fork`; the child path is strictly LibC-only with `_exit` on every failure (`src/server/user_session.cr:28-90`, `src/server/exec_session.cr:31-107`) - the correct pattern for Crystal, whose GC is not fork-safe.
- **Privilege drop ordering (as root)**: `setgid` -> `initgroups` -> `setuid`, all while euid is 0, hard exit on failure; chdir to the user's home happens after the drop so an unreadable home is fatal rather than silently running in the server's cwd.
- **FD and PTY hygiene in the child**: `O_NOCTTY|O_CLOEXEC` on the slave, `setsid` + `TIOCSCTTY` in the child, `dup2` clearing CLOEXEC on 0/1/2, `close_inherited`/`close_range` so the child never inherits the PTY master, listener socket, or other clients' fds. `TIOCSTI` is never used.
- **Framing discipline**: length validated before allocation (`src/protocol/framing.cr:17-19`); clean-EOF vs truncation vs oversize explicitly distinguished (`src/protocol/record_reader.cr:20-38`); hostile count fields bounded against remaining bytes before allocation (`src/protocol/messages.cr:216-238`); hard 64 KiB cap. Allocation-bomb resistant apart from HIGH-3.
- **Terminal lifecycle**: every client exit path restores the tty - block return, exception, and signals via a trap that restores then exits with `128+n` status.
- **Keygen file handling**: secret written 0600 from the moment the file exists (not create-then-chmod), identity dir 0700.

---

## Recommended remediation order

1. **CRIT-1 + CRIT-2 together** (protocol redesign): keyed proof over the unwrapped challenge, transcript extended to include version + identities, explicit key-confirmation MAC, and server host-key verification (pin-on-first-use or known-hosts). A Noise IK-style handshake solves all of these at once.
2. **HIGH-1**: uid/gid verification in the non-root `drop_privileges` path.
3. **HIGH-2**: switch to `getpwnam_r`.
4. **HIGH-3**: length check before `to_i32`; add a spec with a `FF FF FF FF` header; consider wire-parser fuzzing.
5. **MED-1 through MED-5**, then the Low items opportunistically.
