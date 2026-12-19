# agesh

**AGE-encrypted remote shell and file copy.**

Secure remote access using [age](https://age-encryption.org/) post-quantum keys (the ML-KEM-768 + X25519 hybrid, X-Wing) and ChaCha20-Poly1305 instead of SSH's transport. Public keys in `~/.age/authorized_keys` authenticate users, with no CA and no certificates. Post-quantum is the only mode: there is no classical fallback.

Three binaries: `agesh-server` (server), `agesh` (shell client), `age-cp` (file copy over rsync).

## Build

```sh
just build                                          # agesh-server + agesh (release)
shards build age-cp                                 # age-cp; or: crystal build src/cli/copy_main.cr -o bin/age-cp
```

Requires Crystal >= 1.20.0 and the `age-crystal` shard (see `shard.yml`). `just build-static` and `just build-static-with-docker` produce statically linked binaries; the `justfile` header lists their prerequisites.

[Releases](https://github.com/dirless/agesh/releases) carry a source tarball, static Linux binaries for x86_64 and aarch64, and a `SHA256SUMS` file to check them against (`sha256sum -c SHA256SUMS --ignore-missing`). `SHA256SUMS` alone only catches a damaged download: it comes from the same place as the files, so it proves nothing about who built them.

Releases from 0.8.0 on also carry build provenance attestations for the tarball, the `.deb` packages and `SHA256SUMS`. Check a download with the GitHub CLI:

```sh
gh attestation verify agesh_<version>_amd64.deb --repo dirless/agesh
```

A pass proves that the file was built by this repository's release workflow on GitHub Actions, from the commit the attestation names, and has not changed since. It does not say the source is free of bugs, and earlier releases have no attestation.

### Debian package

Each release also carries `agesh_<version>_amd64.deb` and `agesh_<version>_arm64.deb`, built from the static binaries:

```sh
sudo apt install ./agesh_<version>_amd64.deb
```

It installs `agesh` and `age-cp` in `/usr/bin` and `agesh-server` in `/usr/sbin`, and enables and starts the `agesh-server` systemd service, which runs as root and listens on port 2202. The settings are in `/etc/agesh/agesh-server.toml` (a dpkg conffile, so your edits survive upgrades; run `sudo systemctl restart agesh-server` after changing it). The unit checks the file with `--check-config` before it starts the server, so a mistake shows up in `journalctl -u agesh-server`. The same log has the host key fingerprint and public key to compare with what clients pin.

The host key is generated on first start as `/etc/agesh/host_key` (the directory is root-only, mode 0700). As with `openssh-server`, `apt remove` and upgrades keep it and the config; `apt purge` deletes both, and the next install makes a new host key that every client has to pin again. An upgrade restarts the service, which ends the sessions that are open. The unit has no sandboxing options, because each login session inherits them; see the comment in `packaging/deb/agesh-server.service`.

## Setup

```sh
agesh keygen                                   # client: creates ~/.age/identity{,.pub}
echo "age1pq1..." >> ~/.age/authorized_keys    # server: authorize a client key
```

`agesh keygen` writes an `AGE-SECRET-KEY-PQ-1...` identity in the layout `age-keygen` uses (comment lines, then the key) and the matching `age1pq1...` public key, and prints the key's fingerprint. A key pair made by `age-keygen -pq` (age 1.3 or later) works as well. `agesh keygen -f` overwrites an existing identity. `authorized_keys` is one `age1pq1...` public key per line (about 1959 characters each); `#` comments are allowed, and the same key matches in either bech32 case. Classical `age1...` keys are refused.

The server refuses an `authorized_keys` file, a `~/.age` directory, or a home directory that another user could write to (the same rule as `sshd`'s `StrictModes`). The key file and its directory must also belong to the user or root. The key file must be a regular file, not a symbolic link, of at most 256 KiB with no line over 4096 bytes; otherwise it authorizes nobody and the server logs why. Since an upgrade may start enforcing this on a file that used to work, tighten the permissions:

```sh
chmod 700 ~/.age && chmod 600 ~/.age/authorized_keys
```

## Usage

### Server

```sh
agesh-server [-b 0.0.0.0] [-p 2202] [-k ~/.age/host_key] [--ipv6] [-- bind-address]
             [--allow-users LIST] [--allow-groups LIST] [--deny-users LIST] [--deny-groups LIST]
             [--no-root-login] [--no-locked-logins] [-c FILE] [-t]
```

The server is IPv4 only unless started with `--ipv6`, and refuses an IPv6 bind address without it. With `--ipv6` and no `-b` it listens on `::`, which on Linux also accepts IPv4 clients unless `net.ipv6.bindv6only` is set.

On first start the server generates a long-term post-quantum host key (`~/.age/host_key`, an `AGE-SECRET-KEY-PQ-1...` line, created 0600) and prints its fingerprint and public key. Clients pin the full public key, so the key must stay stable across restarts; replacing it makes every client refuse the server until its pin is updated. The key must be a regular file, not a symbolic link, owned by the user the server runs as, and its directory must be owned by that user or root and not be writable by group or others; otherwise the server refuses to start. `-v`/`-h` print the version and the help text.

Who may log in can be narrowed the way `sshd`'s `AllowUsers`, `AllowGroups`, `DenyUsers`, `DenyGroups` and `PermitRootLogin` do it: `--allow-users`, `--allow-groups`, `--deny-users` and `--deny-groups` take comma-separated exact names and may repeat, `--no-root-login` refuses uid 0, and `--no-locked-logins` refuses an account whose shadow password field starts with `!` (locked by `passwd -l` or `usermod -L`; a lone `*` is not locked, as in `sshd`). Locked accounts may log in by default, because `useradd` makes key-only accounts that way and refusing them would lock those out; turn the option on only when your accounts get a real password or are not created locked. It reads `/etc/shadow` (the server must run as root) and fails closed: an account whose shadow entry cannot be read or does not exist is refused, root included, and on a system without shadow(5) the option is an error at startup. Deny lists win; when an allow list is set the account must match one of them. A group matches the account's primary or any supplementary group. The client is told only that the server's policy refused it; the reason goes to the server log. Without these options any account with a valid key may log in, root included.

The server can read its settings from a TOML file: `agesh-server -c /etc/agesh/agesh-server.toml`. Without `-c` no file is read. The keys are `bind`, `ipv6`, `port`, `host_key`, `allow_users`, `allow_groups`, `deny_users`, `deny_groups`, `root_login` (`false` is the same as `--no-root-login`) and `locked_logins` (`false` is the same as `--no-locked-logins`), one for each option; [`agesh-server.toml.example`](agesh-server.toml.example) lists them all at their defaults. A command-line option overrides the file's value for the same setting. A list option (`--allow-users` and the like) replaces the file's list instead of adding to it, so the command line says exactly who is allowed or denied; `--ipv6`, `--no-root-login` and `--no-locked-logins` can only turn a setting on, so a file that sets `ipv6 = true`, `root_login = false` or `locked_logins = false` cannot be undone from the command line. Each option that overrides a different value set in the file is logged as a `[WARN]` line at startup (and by `--check-config`), so an edit to the file that seems to have no effect is explained. The same rules as for the options apply (port range, an IPv6 bind address needs `ipv6 = true`, no empty names), and in addition an unknown key, a value of the wrong type, malformed TOML or a nesting more than 16 levels deep is an error that names the file, the key and, where known, the line (every bad key is reported in one run, one per line; a TOML syntax error stops at the first), and the server does not start, so a typo such as `deny_user` cannot silently allow a login. Because the file decides who may log in, it is read like the host key: a regular file, not a symbolic link, owned by root or the server's user, not writable by group or others, in a directory that is not either, and at most 64 KiB. `-t` / `--check-config` validates the file and the options, prints any error, and exits 0 or 1 without starting the server, for use in a systemd `ExecStartPre`. Like `sshd -t`, it also checks the host key path without reading or creating anything: an existing key must be a regular file owned by the server's user, in a directory only that user or root can change, with no group or other access (start-up would tighten the mode; the check reports it instead); a missing key needs a directory that exists and passes the same checks, since start-up would generate the key there. The IPv6 bind rule is reported as a config error naming the file and key when the address came from the file, and prints the usage text only when it came from the command line.

### Shell client

```sh
agesh [user@host[:port]] [-p 2202] [-i ~/.age/identity] [-H ~/.age/known_hosts] [--strict-host-keys]
```

The user defaults to `$USER` and the port to 2202. A host that starts with `-` can follow a bare `--`. The client authenticates with your identity over the encrypted channel and opens a remote shell in raw terminal mode, forwarding window resizes. It exits with the remote shell's status, or with 255 and a warning if the connection ends before the server reports it. The first connection to a server pins its host key in `~/.age/known_hosts` (created 0600; `AGESH_KNOWN_HOSTS` overrides the path) and prints the key's fingerprint, to compare with the one `agesh-server` prints at startup. The fingerprint is a short `SHA256:` digest shown for comparison only; the pin always holds, and is compared as, the whole key. A later connection that presents a different key is refused, and so is a pin file that is group or world writable. Clients adding a pin take turns through a lock on `known_hosts.lock` next to it, and one that finds a different key pinned for the server in the meantime is refused. Each line of that file is `host:port key` (`[host]:port` for IPv6), optionally followed by a `# comment`; the host is matched ignoring ASCII case and a trailing dot; blank and comment lines are ignored, and any other line stops the connection with an error naming it, as does a carriage return that is not part of a CRLF line ending.

With `--strict-host-keys`, or `AGESH_STRICT_HOST_KEYS=1` in the environment (any value except an empty one, `0`, `false`, `no` and `off` counts), a server with no pin is refused before authentication instead of being pinned: the error prints the fingerprint of the key it presented, so it can be checked against the one the server printed at startup before pinning the key with one connection without strict checking. age-cp honours both, which covers rsync-driven tunnels through the environment variable.

### File copy

```sh
age-cp [-l user] [-p 2202] [-i ~/.age/identity] [--progress] [--strict-host-keys] [--debug] SRC user@host:DEST
age-cp [options] host -- command [args...]     # tunnel mode, the form rsync runs as --rsh
```

Wraps `rsync` (required on both ends), tunneling it over an authenticated agesh session. It needs a command session, so the remote account must have a standard unrestricted shell (see Security below). Flags age-cp does not recognize pass through to rsync, except in tunnel mode, where there is no rsync to take them and they are an error; `--progress` adds rsync's `--info=progress2 -h`, and `--debug` turns on connection logging, including for the tunnel child. A bare `--` ends age-cp's own flags, and everything after it runs as the remote command, word for word.

`~/` in `DEST` is rewritten to a home-relative path, because commands run without a remote shell and `~` is not expanded; `~user` cannot be resolved and is warned about. age-cp exits with the remote command's status.

## Protocol

The wire protocol is version 11, and either side refuses a peer that announces another (v10 and older included), with no negotiation or fallback. Each connection runs five phases: **version exchange** → **X-Wing key exchange with host authentication** (hybrid transport key, server host key proof) → **challenge-response auth** → **session setup** (PTY + shell, or a command's argv for `age-cp`) → **encrypted data channel** (per-record ChaCha20-Poly1305, a separate counter per direction, 64 KiB records, a key that ratchets forward every 32 records).

The client sends an ephemeral X-Wing encapsulation key and a nonce; the server encapsulates to it and announces its long-term X-Wing host key, which the client pins. The client seals a hash H1 of the version, nonce, ephemeral key, ciphertext and host key to the host key, and the server answers with a keyed proof only after it opened that challenge and found H1 in it, so only the holder of the host key can answer and a relay that splices two handshakes fails. H2 then hashes H1 and the host challenge and proof. The transport key is HKDF over both KEM secrets (ephemeral and host) with H2 as the salt, so the two ends only agree if every step agreed. The server seals an auth challenge and H2 to the client's `age1pq1` key; the client opens it, checks H2 in constant time and answers with an HMAC under a key derived separately from the wrap key, so it needs the secret key rather than just public values. The server replies with a key confirmation over H2, MACed under a key derived from the transport key for this purpose alone, so both ends know the session keys match before any session data is trusted.

Both challenge wraps use agesh's own HKDF labels in the `age-terminal.org/v11/` namespace (one pair of wrap and proof keys for the host, another for the client), not the labels of age file stanzas, so an age file encrypted to an identity cannot be presented to it as a challenge, and neither wrap opens as the other. A key must be a plain `age1pq1...` recipient of exactly 1216 bytes; classical keys and plugin or other recipient types are refused. Every handshake and auth message has an exact length, and each is read with a cap at that size, so an unauthenticated peer cannot make the server read or allocate more. Any failure of an X-Wing operation on a peer's value is reported as one uniform error.

Data-channel records carry a tag: stdin/stdout, a window resize, a separate stderr for command sessions, the exit status of both shell and command sessions, and an end-of-session marker. An unknown tag is ignored rather than ending the session, and logged at most once a minute.

**Key ratchet.** Each direction replaces its record key after every 32 records, in step on both ends because both count records: the new key is HKDF-SHA256 of the old one (empty salt, label `age-terminal.org/v11/ratchet`), and the old key is overwritten in place. The nonce counter is not reset. The key of a running session, if it leaks, therefore opens the records from the current batch of at most 32 onwards but not the traffic before it. A record that fails to open ends the session.

**Rekey.** The ratchet alone lets someone who read a running session's keys once follow it to its end, so the client also starts a new X-Wing exchange inside the channel after an hour or 4 GiB (sent plus received), not sooner than 10 s after the last. Records `0x06` (request: the ephemeral encapsulation key), `0x07` (reply: the ciphertext) and `0x08` (done) are always padded; each direction mixes the shared secret into its key (HKDF-SHA256, old key as salt, label `age-terminal.org/v11/rekey`) at the record after the reply or done, in shell and command sessions alike. The server refuses a request within 5 s of the last or while one is in flight. After the client's input has ended there are no further exchanges. It does not help against an attacker who stays in memory or takes over the connection.

**Padding and cover traffic (shell sessions).** Every record of an interactive session, in both directions, is padded: its plaintext is `[0x04][u16 payload length][inner tag][payload][zeros]`, 128, 256, 512, 1024, 2048 or 4096 bytes long, so a keystroke and a 20 byte line look the same. A payload that fits no bucket (over 4092 bytes, such as bulk output) goes out in the plain form, so bulk throughput is unchanged. The receiver unwraps in one place and ends the session on a malformed record (a size that is not a bucket, a length that runs past the record, a padded record inside a padded one, or non-zero padding). To hide when keys are pressed, each end also paces: while its window is open it sends exactly one smallest-bucket record every 20 ms, carrying pending data or, if there is none, chaff (inner tag `0x05`, dropped by the receiver). The client's window opens with input (the first keystroke is sent at once) and closes a random 1 to 2 s after the last; the server's opens on any record it receives and closes 250 ms after the last, so an echo, no echo (a password prompt) and the answer to chaff look alike. Output or input that does not fit the smallest bucket (a paste, command output) is not held to the tick. An idle session sends nothing. Command sessions (`age-cp`) are padded too, with more buckets (on top of the six above, steps of 4 KiB up to a whole 64 KiB record), so the short last record of a burst, stderr, the exit status and the end of the session do not show their exact size; a full 64 KiB record goes out unpadded and keeps the zero-copy path. They are not paced and send no chaff, so the approximate volume, the timing and the duration of a copy are the transfer's own, and the session setup message, which carries the command line, is not padded.

## Upgrading

Releases from 0.8.0 on speak protocol 11. It is a deliberate wire break: it changes the record layout and every HKDF label, and a peer that speaks an older protocol is refused at the version exchange with no fallback. Upgrade the client and the server together; a new client cannot talk to an old server or the other way round. Keys, pins and `authorized_keys` carry over unchanged.

## Upgrading from 0.6

Release 0.7.0 speaks only protocol 9 and later ones only protocol 11, and nothing from 0.6 carries over. Classical identity keys, host keys and known_hosts pins are refused with a message that says what to do, and a 0.6 peer is refused at the version exchange. To upgrade:

- On each client, run `agesh keygen -f` to replace the identity, and send the new `age1pq1...` public key to the servers.
- On each server, replace the old `age1...` entries in `~/.age/authorized_keys` with the new keys.
- On each server, remove the old `~/.age/host_key`; the next start generates a post-quantum host key and prints its fingerprint and key.
- On each client, remove the stale lines from `~/.age/known_hosts`; the first connection pins the new key (compare it with the server's startup output, or use `--strict-host-keys`).

## Security

- **No shell.** The server `fork`s and calls raw `LibC.execve`; a command's arguments arrive as a list and are never re-tokenized, so a path with spaces or quotes survives. No `system()`, backticks or `Process.run`.
- **Fork-safe child.** All Crystal allocations happen pre-fork; the child uses only `LibC`, starting with `prctl(PR_SET_PDEATHSIG)` so it dies with the server, and setting it again after the privilege drop, which clears it. The server forks only from its main thread (the signal fires when the forking thread ends, not the process) and logs an error if it ever does not. The child's supplementary groups are resolved before the fork, and a session whose groups cannot be resolved is refused: the child makes no `initgroups`, malloc or name-service call. It closes every inherited descriptor above 2, the descriptors it creates are close-on-exec, and every signal is back at its default and unblocked before `execve`, however the server was started.
- **Dropped privileges.** Both session types run as the authenticated user: supplementary groups, gid and uid, then the user's home directory, with a 022 umask. The shell starts as a login shell (`argv[0]` is `-` and its name), so `/etc/profile` and the user's profile apply, as with `sshd`. A server running as root first gives the session's terminal to that user (mode 0620 with the `tty` group, otherwise 0600) and refuses the shell session if it cannot.
- **Disconnects.** A client that goes away ends its session even while the child is not reading stdin: the server watches the socket for a hangup and, while a write to the child is stalled, sends empty data records so that a closed client answers with a reset. A live client is never cut off for a slow child. A client that vanishes without any answer (a network partition) is dropped after about two minutes of TCP keepalive on an idle connection; while the server still has unacknowledged data in flight, it is noticed only when TCP retransmission gives up. A command sees end of input only when the client ends it: after a disconnect its process group is signalled before its stdin is closed.
- **Background processes.** A command that exits normally leaves alone what it detached (output redirected away), as `ssh` does. What still holds the command's output, or is running when the client disconnects, gets SIGTERM and then SIGKILL through its process group, including after the command itself has exited. That last part needs Linux 6.9 (`pidfd_send_signal` on a process group); on older kernels processes left by an exited command keep running, because signalling by number could hit a recycled one. A process that starts its own session or group is out of reach.
- **Disabled accounts.** An account whose shell is `nologin` or `false` (by name, at any path) gets neither a shell nor a command, and neither does an account past its shadow expiry date (Linux; reading `/etc/shadow` needs root, so a server without it skips the date). `/etc/shells` is not consulted, an empty shell field means `/bin/sh`, and password aging does not apply to key logins, and neither does password locking unless `--no-locked-logins` is set. While `/etc/nologin` exists, only root gets a session, as with `sshd`.
- **Command sessions.** Commands are executed directly, not through the account's shell, so they (and therefore `age-cp`) are only allowed for a shell known to be unrestricted: `sh`, `ash`, `bash`, `dash`, `zsh`, `ksh`, `ksh93`, `mksh`, `fish`, `csh`, `tcsh`, or an empty field. The name and the symlink target are both checked, so `rbash`, `rksh`, `git-shell` and menu shells are refused; shell sessions are unaffected. `SECURITY.md` lists the limits of this check. A name without `/` is searched in the session's fixed `PATH` (below); a path is used as given, relative ones from the user's home. Both are tried only as the user, and a command that cannot be run exits 127 with a message on stderr.
- **Quiet logs.** A command's log line names the program and the number of arguments, never the arguments.
- **No key probing.** The server challenges every well-formed public key and checks `authorized_keys` only after the proof verifies, so a peer without the secret key cannot test whether a key is authorized for a user. The refusals that follow a valid proof (no such user, no key file, a refused key file, a key that is not listed, a lookup that failed) are all sent 300 ms after the proof, or at the next multiple of 300 ms if finding out took longer, so their timing says nothing either; a success is not delayed.
- **Filtered environment.** The client can set only `TERM`, `COLORTERM`, `LANG`, `LC_*` and `TZ`, and their values are checked; a terminal type that fails the check becomes `dumb`. Nothing is inherited from the server's own environment: `HOME`, `USER`, `LOGNAME` and `SHELL` come from the passwd entry, `LANG` defaults to `C.UTF-8`, and `PATH` is fixed, `/usr/local/bin:/usr/bin:/bin`, with the `sbin` directories added for uid 0. A server started with `sudo -E` or a writable directory in its own `PATH` therefore cannot change what a session runs.
- **Both ends authenticated.** The client proves possession of its X-Wing secret key with a keyed proof over a challenge it must open, and the server proves possession of its pinned host key with a keyed proof over a challenge the client seals to it. Comparisons are constant-time and **per-direction counters** prevent replay.
- **Bounded resources.** Connecting gives up after 10 seconds, a peer that stalls before the session starts is dropped (before authentication 10 s per read and 15 s in total; from authentication to the session 30 s per read and 120 s in total, counted from the connect), and the server serves 64 connections at a time, at most 8 of them from one address. Connections that have not authenticated are capped tighter: 32 at a time, at most 3 from one address. When those 32, or all 64, are taken, a new connection is not refused: it evicts the oldest unauthenticated connection of the source holding the most of them, so peers that connect and stay silent cannot lock out real logins, and an authenticated connection is never evicted. An evicted connection that had been open 2 s or more is penalized like any other failed one; a younger one is not. A source is an IPv4 address or an IPv6 /64 (an IPv4-mapped address counts as IPv4). A source whose connection ends without authenticating (a timeout, a malformed handshake, a bad proof, an unauthorized key, or a drop before finishing) is refused at accept for a while, after OpenSSH's `PerSourcePenalties`: 5 s, or 30 s after a timeout, doubling with each repeat up to 10 minutes, and forgotten after 10 quiet minutes. Loopback is exempt. The table holds up to 65536 sources; when it is full, the sixteenth of the entries whose penalties end soonest is dropped to make room, so an attacker with far more addresses than that can still shake sources loose and keep the server busy with handshakes; restrict who can reach the port if that matters. Lookups that can block (passwd, group and shadow entries, resolving the shell, and reading `authorized_keys`, which can hang on a home on a stuck mount) run on helper threads with a 5 s timeout: at most 16 at a time, 4 for one user or home owner, and none for a user while an earlier one of theirs is stuck; 4 of the 16 are kept for accounts that have an entry in `/etc/passwd` (at most 2 of them for one user or home owner), so while a directory service hangs and a peer with throwaway keys keeps the other 12 stuck, local accounts, root among them, can still log in; a lookup that fails or times out refuses that login and the rest of the server carries on. Refusal log lines are rate-limited (one per reason per minute, with a count of the ones suppressed), and so is the line for a refused `authorized_keys` file (once per path per minute). On teardown, waits of 2 s each bound the exit, a stuck process group is sent SIGTERM and then SIGKILL, and an unresponsive one is abandoned.
- **Session limits.** Before `execve` the child lowers both the soft and the hard limit, so a session cannot raise them again: 4 GiB of address space, 24 h of CPU time, 1024 processes.
- **Login accounting.** When the server runs as root on glibc x86_64 Linux, shell sessions are recorded in utmp and wtmp, so `who`, `w` and `last` show them. Command sessions are not recorded, and a failure to record does not stop the session. The server never waits for a lock on these files for more than a fraction of a second, because any user who can read them can hold one: a locked utmp is skipped with a warning, and wtmp is appended to regardless.
- **Secrets in memory.** On Linux all three programs mark themselves non-dumpable at startup (`PR_SET_DUMPABLE`), so no core dump is written and another process of the same user cannot `ptrace` them or read their memory. Sessions are unaffected, since `execve` resets the flag. Ephemeral private keys, KEM shared secrets, wrap secrets and the auth challenge are wiped once used, and the server wipes a session's keys when it ends; copies the runtime made along the way are not.
- **Minimal surface.** No OpenSSL, no certificates, no SSH daemon. `SECURITY.md` has the threat model and the private reporting channel.

## Tests

```sh
crystal spec   # or: just spec
just lint      # format check + ameba
git config core.hooksPath .githooks   # enable the ameba/warnings pre-commit gate
```

Specs live under `spec/`, mirroring `src/`. Unit specs cover the codecs, framing, crypto and argument rules; the protocol entry points are also driven against each other over real socket pairs, and the PTY and exec paths run with a real forked child.

## License

Apache-2.0
