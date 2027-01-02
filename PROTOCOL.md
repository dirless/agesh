# Protocol and security

This is the technical reference for agesh. For day-to-day use, see the
[README](README.md).

- [Primitives](#primitives)
- [Connection phases](#connection-phases)
- [Data channel](#data-channel)
- [Traffic analysis](#traffic-analysis)
- [Keys and files](#keys-and-files)
- [Who gets a session](#who-gets-a-session)
- [Session environment](#session-environment)
- [Resource limits](#resource-limits)
- [Server configuration](#server-configuration)
- [File copy](#file-copy)
- [Known limitations](#known-limitations)

## Primitives

X-Wing (ML-KEM-768 + X25519), HKDF-SHA256 and ChaCha20-Poly1305 from the
`age-crystal` shard, plus SHA-256 and HMAC-SHA256 for handshake hashes, proofs
and key confirmation. No OpenSSL and no certificates.

The protocol version is 12. A peer announcing any other version is refused;
there is no negotiation and no classical mode.

## Connection phases

1. **Version exchange.**
2. **Key exchange and host authentication.**
3. **Client authentication.**
4. **Session setup:** a PTY and shell, or a command's argv for `age-cp`.
5. **Encrypted data channel.**

### Key exchange and host authentication

- The client sends an ephemeral X-Wing encapsulation key and a nonce. The server
  returns the ciphertext and its long-term X-Wing host key, which the client
  pins. The ephemeral seed is wiped right after decapsulation.
- The client seals a challenge to the host key. Its plaintext is the relay
  binding H1 = SHA-256(label, version, nonce, ephemeral key, ciphertext, host
  key). The server answers with a keyed proof only after the opened plaintext
  equals H1 in constant time. Only the holder of the host key can answer, and a
  relay that splices two connections fails because each leg has its own H1.
- H2 = SHA-256(label, H1, the host challenge's encapsulation key, its sealed
  challenge and the host proof). The auth challenge, auth proof and key
  confirmation all bind H2.
- The transport key is HKDF over `ss_ephemeral || ss_host` with H2 as the salt,
  so the two ends agree only if every step agreed. A raw KEM secret is never
  used as a key.

### Client authentication

- The server seals a random challenge and H2 to the client's `age1pq1` key.
- The client opens it, checks H2 in constant time and answers with an HMAC under
  the proof key. This requires the secret key.
- The server replies with a key confirmation over H2, MACed under a key derived
  from the transport key for this purpose alone.
- The server challenges every well-formed key and checks `authorized_keys` only
  after the proof verifies, so nobody can probe which keys are authorized.
- All refusals after a valid proof (unknown user, no key file, refused key file,
  unlisted key, failed lookup) are sent at a multiple of 300 ms after the proof,
  so differences between causes below 300 ms are hidden, but which 300 ms
  multiple the lookup fell into is still observable. Success is not delayed.

### Hardening

- **Key separation.** For each wrap, `prk = HKDF-Extract(SHA-256(enc ||
  recipient key), shared secret)`, then HKDF-Expand under distinct labels gives
  a wrap key and a separate proof key. A wrap uses a zero nonce, once per key.
  Nothing derived from a secret is sent unless the AEAD opened.
- **Labels.** All are in the `age-terminal.org/v12/` namespace, distinct from
  age's, so an age file stanza cannot be presented as a challenge. The host and
  auth wraps do not open as each other.
- **Bounded sizes.** Handshake messages have exact lengths, and every handshake
  and auth message is read with a cap at its maximum (2 to 2337 bytes, plus the
  17-byte record overhead for sealed auth records), so an unauthenticated peer
  cannot make the server read or allocate more. An auth request's username is
  capped at 256 bytes and its key at 1959 characters before decoding; an auth
  result carries a refusal message of at most 256 bytes.
- **Uniform errors.** Any X-Wing failure on a peer's value gives one error
  without a backtrace.

## Data channel

Records are encrypted with ChaCha20-Poly1305, with a separate counter per
direction (which prevents replay) and at most 64 KiB each. They carry
stdin/stdout, window resizes, stderr, the exit status and an end-of-session
marker. Unknown tags are ignored and logged at most once a minute. A record that
fails to open ends the session.

### Key ratchet

Immediately after the key confirmation of authentication succeeds, both ends
replace both direction keys with HKDF-SHA256 of the old ones (empty salt,
label `age-terminal.org/v12/ratchet`) and wipe the confirmation key. The
nonce counters are not reset. The initial keys therefore live only for the
authentication records.

After every 32 records each direction repeats that step on its own: it
replaces its key with HKDF-SHA256 of the old one (empty salt, label
`age-terminal.org/v12/ratchet`) and overwrites the old key. The nonce counter
is not reset. The first ratchet also wipes the confirmation key.

A leaked session key therefore opens the current batch of at most 32 records
and everything after it until the next rekey, but nothing earlier. A leak of
the transport key as it stood before authentication opens only the
authentication records, which the ratchet above retires as soon as the key
confirmation succeeds.

### Rekey

The client starts a new X-Wing exchange inside the channel after one hour or
4 GiB (sent plus received), and not sooner than 10 s after the last one.

- Records `0x06` (request: encapsulation key), `0x07` (reply: ciphertext) and
  `0x08` (done) are always padded, to 2048 or 128 bytes.
- Each direction derives its new key with HKDF-SHA256 (shared secret as input,
  old key as salt, hash of the exchange as context, label
  `age-terminal.org/v12/rekey`), switching at a defined record.
- The server refuses a request within 5 s of the previous one or while one is in
  flight, and ends the session on a malformed or unexpected rekey record.
- Once the client's input has ended there are no more exchanges. This affects
  commands such as `age-cp host -- command < /dev/null`, but not copies, which
  keep input open until the protocol ends.
- Neither end writes after its session end: the client drops rekey records
  after its end, and the server drops any record still waiting when the exit
  code goes out, so the session ends on that record.

A rekey locks out someone who read the keys once and left. It does not help
against an attacker who stays in the process's memory or takes over the
connection, because the exchange is authenticated only by the current keys.

## Traffic analysis

### Shell sessions

- Every record is padded to 128, 256, 512, 1024, 2048 or 4096 bytes, as
  `[0x04][u16 payload length][inner tag][payload][zeros]`. A malformed padded
  record ends the session.
- Each end sends one 128-byte bucket record every 20 ms while its window is open,
  carrying data or chaff (inner tag `0x05`). The client's window runs from input
  until a random 1 to 2 s after the last keystroke. The server's runs from any
  client record until 250 ms after the last. An idle session sends nothing.
- For input and output that fit the smallest bucket (124 bytes), an observer
  cannot read keystroke timing or tell an echo from a password prompt.

Still visible:

- The size (to the bucket) and timing of anything larger, such as a paste or
  command output. Payloads over 4092 bytes go out unpadded.
- The start and length of a typing burst, and the session's start and duration.

While a window is open, chaff costs about 50 records of 148 bytes a second in
each direction. A client with a valid key can keep the server sending at that
rate for as long as it keeps sending.

### Command sessions

- Records are padded to the buckets above, then in 4 KiB steps up to 64 KiB.
  This hides the exact size of small files, the last piece of large ones, stderr,
  the exit status and the end of the session.
- A read fills at most 65519 bytes (`MAX_PAYLOAD_SIZE`), so a full record
  still seals into one 64 KiB frame. Payloads of the three largest sizes
  (65517 to 65519 bytes) fit no bucket and are not padded.
- There is no pacing or chaff, so a copy's approximate volume, timing and
  duration are visible.
- The session setup and ready messages are not padded, so the length of the
  command line is visible.

The host key is sent in the clear, so an observer can recognise a server.

## Keys and files

### Identities

`agesh keygen` writes an `AGE-SECRET-KEY-PQ-1...` identity and the matching
`age1pq1...` public key, and prints its fingerprint. `-f` overwrites an existing
identity. Keys from `age-keygen -pq` (age 1.3 or later) also work. Only plain
`age1pq1...` recipients are accepted: no classical, plugin or other types.

Loading reads the identity through a descriptor opened with `O_NOFOLLOW`, so it
must be a regular file owned by this user or root, in a directory owned by this
user or root that group and others cannot write to; a symbolic link, FIFO or
device is refused without blocking. A file readable by other users is tightened
to 0600 through that descriptor after a warning on stderr.

### authorized_keys

One public key per line; `#` comments are allowed and either bech32 case
matches. The server refuses the file, with a logged reason, if:

- the file, `~/.age`, the home directory or any directory above the home is
  writable by another user. A sticky world-writable directory, like `/tmp`, is
  allowed only where it is meant to be — the home directory and the directories
  above it, which is what lets a home sit under `/tmp` — because it stops anyone
  replacing an entry already there. `~/.age` itself gets no such exemption;
- the file, `~/.age`, the home directory or any directory above the home is
  not owned by the user or root;
- the home directory, `~/.age` or the file is a symbolic link, or any of the
  home's directories is not a directory — on Linux the server walks to the
  file by directory descriptors, opening the root and every component of the
  home, then `~/.age` and the file, each without following a link and against
  the descriptor of the one above, so a link planted at any component is
  refused instead of followed, whatever it points at; a home named by more
  than 64 directories is refused, which bounds the walk; elsewhere the
  path-based fallback lstat's every component of the home and refuses a link
  at any of them and at the file with `O_NOFOLLOW`, which leaves a race
  between the check and the open that the descriptor walk closes;
- the file is not a regular file (symbolic links included), is over 256 KiB,
  has a line over 4096 bytes, or is not valid UTF-8;
- the key path is not absolute — a home of `.` or a bare name would resolve the
  file against the server's working directory instead of the account's, so the
  account authorizes nobody.

The descriptor walk is Linux-only, as are the releases; on other platforms
the fallback above is best effort.

### Host key

Generated on first start (`~/.age/host_key`, mode 0600). The server refuses to
start unless it is a regular file (not a symbolic link), owned by the server's
user, in a directory owned by that user or root that group and others cannot
write to. Replacing it makes every client refuse the server until its pin is
updated.

### known_hosts

- Created 0600 at `~/.age/known_hosts`; `AGESH_KNOWN_HOSTS` overrides the path,
  expanded the same way in both `agesh` and `age-cp`: `~` becomes the home
  directory and a relative path resolves against the working directory, so the
  two binaries never pin different files. If the file the override resolves to
  has no pin for the host, strict mode refuses the server and non-strict mode
  pins the key afresh. A group or world writable file is refused. The file is
  capped at 256 KiB, the same limit as `authorized_keys`; a larger one is an
  error, not read.
- Each line is `host:port key` (`[host]:port` for IPv6), with an optional
  `# comment`. Host matching ignores ASCII case and a trailing dot. Any other
  non-blank, non-comment line, or a stray carriage return, is an error. A host
  whose label would not round-trip — whitespace, control characters, a leading
  `#` — is refused at record time, before anything is written.
- Clients adding pins take turns through a lock on `known_hosts.lock`.
- The whole key is pinned and compared. The `SHA256:` fingerprint is for display
  only.
- Strict mode is `--strict-host-keys`, or `AGESH_STRICT_HOST_KEYS` set to
  anything except empty, `0`, `false`, `no` or `off`; the comparison is
  case-insensitive and ignores surrounding whitespace. It refuses a server
  with no pin before authentication. `age-cp` honours both.

## Who gets a session

### Access options

- Names are exact, and compared as the account record spells them, not as the
  client typed them. A group matches the primary or any supplementary group.
- Deny lists win. When an allow list is set, the account must match it.
- The client is only told that policy refused it; the reason goes to the log.
- With a deny-group list, a login is refused if groups cannot be resolved. glibc
  silently omits groups from a directory service that is down, so for deny groups
  held in a directory, also deny the users by name or use an allow list.
- `--no-locked-logins` refuses accounts whose shadow password starts with `!`
  (`passwd -l`, `usermod -L`; a lone `*` is not locked). It is off by default
  because `useradd` creates key-only accounts that way. It needs root and
  shadow(5), and refuses any account whose shadow entry cannot be read.

To shut out one account, expire it (`chage -E 0`), give it the shell `nologin`,
or remove its `authorized_keys`.

### Accounts that are always refused

- A shell named `nologin` or `false`.
- Past the shadow expiry date (Linux, when the server runs as root). A root
  server also refuses an account whose shadow entry cannot be read at all —
  missing, or a name service that reports "no entry" — because its expiry
  cannot be checked, so `chage -E 0` cannot be bypassed by making the entry
  unreadable. A server that is not root cannot read shadow(5), so it does not
  enforce expiry.
- Any non-root account while `/etc/nologin` exists.

`/etc/shells` is not consulted, an empty shell field means `/bin/sh`, and
password aging does not apply. There is no PAM, so PAM modules such as
`pam_access`, `pam_faillock`, `pam_limits` and `pam_systemd` have no effect.

### Command sessions

Commands run directly, not through the account's shell. They (and so `age-cp`)
are allowed only if the shell is known to be unrestricted: `sh`, `ash`, `bash`,
`dash`, `zsh`, `ksh`, `ksh93`, `mksh`, `fish`, `csh`, `tcsh` or an empty field.
Both the name and the symlink target are checked, so `rbash`, `rksh`,
`git-shell` and menu shells are refused.

The check goes by name: a restricted shell copied or hard linked under a listed
name, or a wrapper script called `bash`, is not detected. Restrictions in startup
files do not apply to commands.

## Session environment

- **Privileges.** Sessions run with the user's supplementary groups, gid and uid,
  in their home directory, with umask 022. A root server gives the terminal to
  the user (mode 0620 with group `tty`, otherwise 0600) or refuses the session.
- **Shell.** Started as a login shell, so `/etc/profile` and the user's profile
  apply.
- **Commands.** Arguments arrive as a list and are never re-tokenized. There is
  no `system()`, backticks or `Process.run`. A name without `/` is searched in
  `PATH`; relative paths start at the home directory. A command that cannot run
  exits 127. `~` is not expanded.
- **Environment.** The client can set only `TERM`, `COLORTERM`, `LANG`, `LC_*`
  and `TZ`, and values are checked. Nothing is inherited from the server: `HOME`,
  `USER`, `LOGNAME` and `SHELL` come from passwd, `LANG` defaults to `C.UTF-8`,
  and `PATH` is `/usr/local/bin:/usr/bin:/bin` (plus `sbin` for root).
- **Fork safety.** All allocation happens before `fork`; the child only uses
  `LibC`. It dies with the server (`PR_SET_PDEATHSIG`), closes inherited
  descriptors and resets signals before `execve`.
- **Disconnects.** A vanished client ends its session, even if the child is not
  reading input. A network partition on an idle connection is detected by TCP
  keepalive on both ends: the server gives up on a client that went quiet after
  about two minutes of probes, and the client on a black-holed server after
  about thirty seconds (15 s idle, then 3 probes 5 s apart), which restores the
  terminal from raw mode and exits non-zero. A slow child never cuts off a live
  client. A command sees end of input only if the client ends it.
- **Suspension.** Raw mode clears `ISIG`, so the user cannot Ctrl-Z the client,
  but another process can still send it SIGTSTP. That is trapped: the terminal is
  handed back to the shell (cooked) before the process stops, and raw mode is
  re-entered when it is continued, as `ssh` does. SIGSTOP cannot be trapped or
  blocked by any program, so a `kill -STOP` still leaves the tty raw until the
  process is resumed; this is the one suspend path that cannot be fixed here.
- **Background processes.** A command that exits normally leaves detached
  processes alone, as with `ssh`. In a command session, processes still holding
  the command's output, or running at disconnect, get SIGTERM then SIGKILL
  through its process group, and the session's pidfd handle keeps reaching the
  group after the command has exited — which needs Linux 6.9, and without it
  such processes are left running. Shell sessions have no such handle: they
  signal their group only while the shell itself is alive. A process that
  starts its own session or group is out of reach either way.
- **Exit status.** `agesh` and `age-cp` exit with the remote status. `agesh`
  exits 255 if the connection ends before the status arrives.
- **Login records.** Root servers on glibc x86_64 record shell sessions (not
  commands) in utmp and wtmp. A locked utmp is skipped with a warning.
- **Logs.** A command is logged by program name and argument count only.
- **Secrets in memory.** On Linux all three programs are non-dumpable
  (`PR_SET_DUMPABLE`). Ephemeral keys, shared secrets, challenges and session
  keys are wiped after use. Long-term keys are not: loading an identity or host
  key makes deliberate String copies of its file text, and the decode
  transforms them again, which are never wiped — only the decoded seed bytes
  are zeroized, after the key is expanded. Copies made by the runtime are not
  wiped either.

## Resource limits

### Connections

| Limit | Value |
|-------|-------|
| Connect timeout (client) | 10 s |
| Before authentication | 10 s per read, 15 s total |
| Authentication to session | 30 s per read, 120 s total from connect |
| Connections | 64, at most 8 per source |
| Unauthenticated connections | 32, at most 3 per source |

A source is an IPv4 address or an IPv6 prefix (`source_ipv6_prefix`, /48 by
default: a typical ISP delegation is a /56 or a /48, and a group narrower than
the delegation would let one holder present many independent sources). The
prefix must be 32..127: narrower than /32 would pool whole IPv6 allocations
into one source, whose failures could refuse unrelated clients at accept, and
/128 names a single address, which groups nothing.

When slots are full, a new connection evicts the oldest unauthenticated
connection of the heaviest source, so one silent peer alone cannot lock
out logins. Authenticated connections are never evicted, and an eviction
penalizes its victim only with the base penalty, never an escalated one,
so arranged evictions cannot walk a source to the cap. An eviction of a
connection younger than the 2 s grace forgives the victim, but the
newcomer's source pays the same base penalty, so keeping the pool full of
young slots does not make churn free. That is not the
same as being lockout-proof, deliberately: about 31 sources — the 32
unauthenticated slots less the victim's — can churn in cycles of 5 s, or
30 s after a timeout, and deny a chosen victim whose login takes longer
than the 2 s eviction grace, for as long as they keep churning. Each
attacker pays only its base penalty per cycle, but the group holds the
victim out; refusing newcomers instead of evicting would trade this for
a lockout any single silent peer could hold.

### Penalties

A source whose connection ends without authenticating is refused for 5 s, or
30 s if it ran into a timeout. Each penalty is that event's base doubled once
per earlier offence still remembered, up to 10 minutes, so a later penalty can
be shorter than an earlier one — a 30 s timeout followed by 10 s — and an
offence is forgotten after 10 quiet minutes. An eviction counts only if the
connection was open for 2 s or more, and its penalty is the base one: it
neither doubles nor raises the doubling streak, so arranged evictions cannot
walk a source to the cap. An eviction of a younger connection forgives the
victim but charges the newcomer's source the base penalty instead, so a
group that recycles young slots pays per churned connection like any
other. Loopback is exempt unless the server sets `penalize_loopback`. The
table holds 65536 sources; when full, expired entries are swept and a new
offence is not recorded rather than dropping an active penalty of another
source, so a flood of new sources cannot mass-forgive the penalties held.

A connection that authenticates but is then refused by the access or account
policy is charged the same penalty: the refusal is recorded as the source's
offence, doubling per repeat like any other, so a key holder denied by policy
cannot cycle refused connections without backoff. The refusal lines are
rate-limited per fixed forensic key, so even the first churn costs a bounded
number of log lines per interval.

### Sessions

Each session is hard-limited to 4 GiB of address space (Linux only,
`RLIMIT_AS`), 24 h of CPU time and 1024 processes. At teardown, the process
group gets SIGTERM then SIGKILL, with 2 s waits, and an unresponsive one is
abandoned.

### Blocking lookups

The server handles connections on one thread. Lookups that can hang (passwd,
group, shadow, resolving the shell, reading `authorized_keys`) run on helper
threads:

- 5 s timeout; a failed lookup refuses only that login.
- At most 16 helpers, at most 4 per user or home owner, and no new call for one
  while an earlier of its calls is stuck. A local account's calls are the
  exception: a stuck general helper of its name does not keep its next general
  lookup out.
- 4 of the 16 are reserved for accounts listed in `/etc/passwd` (2 per account,
  counted across all of its lookups by the uid `/etc/passwd` resolves it to).
  This keeps the reserved lane open for local accounts, root included, while a
  directory service is down, and keeps a peer from locking a local account out
  by leaving lookups of its name stuck. This does not change who may log in. An
  unauthenticated peer can still occupy reserved helpers by driving lookups of
  known local account names while a directory service hangs, so the reservation
  limits that lockout rather than preventing it.
- If a local account's group lookup does not finish, the session gets the groups
  from `/etc/group` (possibly fewer than usual) and a warning is logged. This
  fallback is never used for `--allow-groups` or `--deny-groups`.

Refusal log lines are rate-limited to one per reason per minute (per path for
`authorized_keys`). The listener and per-connection lines (accept failures,
new, closed, errored, penalized, dropped, evicted, session started/rejected/
aborted, malformed setup, spawn failure, and closed at the pre-authentication
deadline) are rate-limited the same way, and auth attempt lines one per source
per minute, so a peer churning failed connections cannot raise a line per
attempt.

Successful-auth lines are the deliberate exception: they are not throttled,
one per authenticated connection. Each is the per-login forensic audit record,
the analogue of sshd's `Accepted publickey`, and producing one requires a
valid revocable key, with the connection caps and KEM cost bounding the rate.

## Server configuration

`agesh-server -c FILE` reads a TOML file; without `-c` no file is read.
[`agesh-server.toml.example`](agesh-server.toml.example) lists every key.

- Command-line options override the file, with a warning. A list option replaces
  the file's list. `--ipv6`, `--no-root-login` and `--no-locked-logins` can only
  turn a setting on.
- Unknown keys, wrong types, invalid values, malformed TOML or nesting over 16
  levels stop the server from starting.
- The file must be a regular file (not a symbolic link), owned by root or the
  server's user, in a directory and with a mode that others cannot write to, and
  at most 64 KiB.
- `-t` / `--check-config` checks the file, options and host key path without
  creating or changing anything, and exits 0 or 1.
- The server is IPv4 only unless given `--ipv6`. With `--ipv6` and no `-b` it
  listens on `::`, which on Linux usually accepts IPv4 too.

## File copy

`age-cp` carries the rsync protocol over an authenticated command session. It
announces version 31, and the two ends settle on the lower of the two
announcements with a floor of 27: a stock peer runs at the version it would
have used, and anything older than 27 is refused. Nothing changes on the wire
for it: the session is an ordinary command session whose argv is a server
command line, and the data is the rsync protocol's own bytes in data records.

- Direct mode (`age-cp [options] source [user@]host:dest` and the reverse for a
  pull) runs the rsync core in the `age-cp` process. The far end is started as
  `age-cp --rsync-server --server [--sender] ARGS...`, where `ARGS` are the
  server options the core builds for the copy. `--rsync-path=PROGRAM` starts
  `PROGRAM --server ARGS...` instead, for a host that has only the stock rsync.
  There is no fallback: when the far end does not start the copy, the error
  names `--rsync-path=rsync`.
- Direct mode sends the source or destination path as a command argument, not
  through a shell, so a path with spaces, globs or semicolons names the file it
  says. Tunnel mode (`rsync --rsh="age-cp ..."`) still needs `-s` on the rsync
  command line for the same reason.
- Only one end is remote: a copy between two hosts, or between two local paths,
  is a usage error. A leading `~/` in a remote path is resolved relative to the
  home directory, since no shell runs on the far end. `~user` is not resolved.
- Direct copies use `-az` unless a `--no-...` option such as `--no-compress`
  takes a part away. Device nodes and fifos (`-D`) are opt-in and not part of
  the default, so a pull cannot plant them from what the far end sent.
- Two `age-cp` ends always use xxHash (`xxh128`) checksums and zstd compression.
  With a stock rsync the methods are negotiated.
- Options the core does not carry, such as `-e`, `--rsh` and `--protect-args`,
  are refused by name rather than passed on. `--safe-links` is
  carried, and is the way to refuse links that point outside the tree.
- A copy succeeds only if the local side did too. A local read or write error,
  or a session that ends before the protocol does, closes the connection and
  exits non-zero, even if the remote status was 0.
- A finished copy waits up to thirty seconds for the far end to end the
  session. A far end that stays alive but never ends it — answering TCP
  keepalive but sending no session end — is cut off at that deadline, like a
  failed copy, and exits non-zero.
- `--progress` shows one line for the whole copy on standard output: bytes on
  the session (after compression), rate, time and file counts. There is no
  percentage. `--debug` logs the connection.
- Tunnel mode (`age-cp host -- command`) keeps its meaning: everything after
  `--` is the remote command, and unknown flags are an error.

## Known limitations

- **No independent audit**, of agesh or of `age-crystal` (pinned at 0.9.2).
  `age-crystal` does not guarantee constant-time behaviour. It is tested against
  Project Wycheproof vectors and with ctgrind-style checks, which is not proof.
- **Quantum attackers.** X25519 only helps against classical attackers. Against a
  quantum attacker, everything rests on ML-KEM and its implementation.
- **Trust on first use.** An attacker controlling the network during the first
  connection can get their own key pinned. Compare fingerprints out of band, or
  use `--strict-host-keys`.
- **Early records.** A leaked transport key opens only the authentication
  records: both ends ratchet their keys as soon as the key confirmation
  succeeds, so the initial keys seal nothing else. A leaked session key still
  opens its current batch of at most 32 records.
- **Flooding.** A flood from many addresses can evict a login in progress, or
  fill the penalty table. 64 authenticated connections refuse newcomers. Restrict
  who can reach the port if this matters.
- **Handshake cost.** About 1.1 ms for the handshake and 0.6 ms for
  authentication on the server (development machine). Anyone can generate a key,
  so any peer can cause one passwd lookup and one `authorized_keys` read per
  connection.
- **Hung lookups.** A stuck helper keeps its thread until the kernel releases it.
  Directory-only accounts are refused while the general helpers are all busy. A
  local user who hangs their own home can occupy reserved helpers. With group
  allow or deny lists, a hung directory refuses logins. A lookup stuck for 5 s is
  visible in refusal timing.
- **Forking thread.** `PR_SET_PDEATHSIG` fires when the forking thread ends. The
  server forks only from the main thread and logs an error if it ever does not.
