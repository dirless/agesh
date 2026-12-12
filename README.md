# agesh

**AGE-encrypted remote shell and file copy.**

Secure remote access using [age](https://age-encryption.org/) (X25519 + ChaCha20-Poly1305) instead of SSH's transport. Public keys in `~/.age/authorized_keys` authenticate users, with no CA and no certificates.

Three binaries: `agesh-server` (server), `agesh` (shell client), `age-cp` (file copy over rsync).

## Build

```sh
just build                                          # agesh-server + agesh (release)
shards build age-cp                                 # age-cp; or: crystal build src/cli/copy_main.cr -o bin/age-cp
```

Requires Crystal >= 1.20.0 and the `age-crystal` shard (see `shard.yml`). `just build-static` and `just build-static-with-docker` produce statically linked binaries; the `justfile` header lists their prerequisites.

[Releases](https://github.com/dirless/agesh/releases) carry a source tarball, static Linux binaries for x86_64 and aarch64, and a `SHA256SUMS` file to check them against (`sha256sum -c SHA256SUMS --ignore-missing`).

## Setup

```sh
agesh keygen                                   # client: creates ~/.age/identity{,.pub}
echo "age1..." >> ~/.age/authorized_keys       # server: authorize a client key
```

`agesh keygen -f` overwrites an existing identity. `authorized_keys` is one `age1...` key per line; `#` comments are allowed, and the same key matches in either bech32 case.

The server refuses an `authorized_keys` file, a `~/.age` directory, or a home directory that another user could write to (the same rule as `sshd`'s `StrictModes`). The key file and its directory must also belong to the user or root. The key file must be a regular file, not a symbolic link, of at most 64 KiB with no line over 1024 bytes; otherwise it authorizes nobody and the server logs why. Since an upgrade may start enforcing this on a file that used to work, tighten the permissions:

```sh
chmod 700 ~/.age && chmod 600 ~/.age/authorized_keys
```

## Usage

### Server

```sh
agesh-server [-b 0.0.0.0] [-p 2202] [-k ~/.age/host_key] [--ipv6] [-- bind-address]
             [--allow-users LIST] [--allow-groups LIST] [--deny-users LIST] [--deny-groups LIST]
             [--no-root-login]
```

The server is IPv4 only unless started with `--ipv6`, and refuses an IPv6 bind address without it. With `--ipv6` and no `-b` it listens on `::`, which on Linux also accepts IPv4 clients unless `net.ipv6.bindv6only` is set.

On first start the server generates a long-term host key (`~/.age/host_key`, created 0600). Clients pin its public half, so the key must stay stable across restarts; replacing it makes every client refuse the server until its pin is updated. The key must be a regular file, not a symbolic link, owned by the user the server runs as, and its directory must be owned by that user or root and not be writable by group or others; otherwise the server refuses to start. `-v`/`-h` print the version and the help text.

Who may log in can be narrowed the way `sshd`'s `AllowUsers`, `AllowGroups`, `DenyUsers`, `DenyGroups` and `PermitRootLogin` do it: `--allow-users`, `--allow-groups`, `--deny-users` and `--deny-groups` take comma-separated exact names and may repeat, and `--no-root-login` refuses uid 0. Deny lists win; when an allow list is set the account must match one of them. A group matches the account's primary or any supplementary group. The client is told only that the server's policy refused it; the reason goes to the server log. Without these options any account with a valid key may log in, root included.

### Shell client

```sh
agesh [user@host[:port]] [-p 2202] [-i ~/.age/identity] [-H ~/.age/known_hosts] [--strict-host-keys]
```

The user defaults to `$USER` and the port to 2202. A host that starts with `-` can follow a bare `--`. The client authenticates with your identity over the encrypted channel and opens a remote shell in raw terminal mode, forwarding window resizes. It exits with the remote shell's status, or with 255 and a warning if the connection ends before the server reports it. The first connection to a server pins its host key in `~/.age/known_hosts` (created 0600; `AGESH_KNOWN_HOSTS` overrides the path) and prints the key, to compare with the one `agesh-server` prints at startup. A later connection that presents a different key is refused, and so is a pin file that is group or world writable. Clients adding a pin take turns through a lock on `known_hosts.lock` next to it, and one that finds a different key pinned for the server in the meantime is refused. Each line of that file is `host:port key` (`[host]:port` for IPv6), optionally followed by a `# comment`; the host is matched ignoring ASCII case and a trailing dot; blank and comment lines are ignored, and any other line stops the connection with an error naming it, as does a carriage return that is not part of a CRLF line ending.

With `--strict-host-keys`, or `AGESH_STRICT_HOST_KEYS=1` in the environment, a server with no pin is refused before authentication instead of being pinned: the error prints the key it presented, so it can be checked against the server's and added to `known_hosts` as `host:port key`. age-cp honours both, which covers rsync-driven tunnels through the environment variable.

### File copy

```sh
age-cp [-l user] [-p 2202] [-i ~/.age/identity] [--progress] [--strict-host-keys] [--debug] SRC user@host:DEST
age-cp [options] host -- command [args...]     # tunnel mode, the form rsync runs as --rsh
```

Wraps `rsync` (required on both ends), tunneling it over an authenticated agesh session. It needs a command session, so the remote account must have a standard unrestricted shell (see Security below). Flags age-cp does not recognize pass through to rsync; `--progress` adds rsync's `--info=progress2 -h`, and `--debug` turns on connection logging, including for the tunnel child. A bare `--` ends age-cp's own flags, and everything after it runs as the remote command, word for word.

`~/` in `DEST` is rewritten to a home-relative path, because commands run without a remote shell and `~` is not expanded; `~user` cannot be resolved and is warned about. age-cp exits with the remote command's status.

## Protocol

The wire protocol is version 8, and either side refuses a peer that announces another (v7 and older included). Each connection runs five phases: **version exchange** → **authenticated X25519 key exchange** (HKDF transport key, server host key proof) → **challenge-response auth** → **session setup** (PTY + shell, or a command's argv for `age-cp`) → **encrypted data channel** (per-record ChaCha20-Poly1305, a separate counter per direction, 64 KiB records).

The exchange is committed to before anything else: both sides hash the protocol version, both ephemeral public keys, the server's host key and a client nonce into a transcript. The server announces its long-term host key and must then unwrap a challenge addressed to it and answer with an HMAC keyed by that wrap's shared secret, so only the real server can answer; the client pins that key. The auth challenge never travels in the clear, and the client's proof is an HMAC keyed by the AGE-wrap shared secret, so it needs the AGE secret key rather than just the public values. The server replies with a key confirmation MACed under a per-direction key derived from the transport key for this purpose alone, so both ends know the session keys match before any session data is trusted. A relay that splices two handshakes fails, since each leg has its own transcript.

The two challenge wraps use agesh's own HKDF labels (`age-terminal.org/v8/auth-wrap` and `age-terminal.org/v8/host-wrap`), not the label of age file stanzas, so an age file encrypted to an identity cannot be presented to it as a challenge, and neither wrap opens as the other. A challenge key must be a plain X25519 recipient (`age1...`, 32 bytes); plugin and other recipient types are refused.

Data-channel records carry a tag: stdin/stdout, a window resize, a separate stderr for command sessions, the exit status of both shell and command sessions, and an end-of-session marker. An unknown tag is logged and ignored rather than ending the session.

## Security

- **No shell.** The server `fork`s and calls raw `LibC.execve`; a command's arguments arrive as a list and are never re-tokenized, so a path with spaces or quotes survives. No `system()`, backticks or `Process.run`.
- **Fork-safe child.** All Crystal allocations happen pre-fork; the child uses only `LibC`, starting with `prctl(PR_SET_PDEATHSIG)` so it dies with the server, and setting it again after the privilege drop, which clears it. It closes every inherited descriptor above 2, the descriptors it creates are close-on-exec, and SIGPIPE is reset before `execve`.
- **Dropped privileges.** Both session types run as the authenticated user: supplementary groups, gid and uid, then the user's home directory, with a 022 umask. The shell starts as a login shell (`argv[0]` is `-` and its name), so `/etc/profile` and the user's profile apply, as with `sshd`. A server running as root first gives the session's terminal to that user (mode 0620 with the `tty` group, otherwise 0600) and refuses the shell session if it cannot.
- **Disconnects.** A client that goes away ends its session even while the child is not reading stdin: the server watches the socket for a hangup and, while a write to the child is stalled, sends empty data records so that a closed client answers with a reset. A live client is never cut off for a slow child. A client that vanishes without any answer (a network partition) is dropped after about two minutes of TCP keepalive on an idle connection; while the server still has unacknowledged data in flight, it is noticed only when TCP retransmission gives up. A command sees end of input only when the client ends it: after a disconnect its process group is signalled before its stdin is closed.
- **Background processes.** A command that exits normally leaves alone what it detached (output redirected away), as `ssh` does. What still holds the command's output, or is running when the client disconnects, gets SIGTERM and then SIGKILL through its process group, including after the command itself has exited. That last part needs Linux 6.9 (`pidfd_send_signal` on a process group); on older kernels processes left by an exited command keep running, because signalling by number could hit a recycled one. A process that starts its own session or group is out of reach.
- **Disabled accounts.** An account whose shell is `nologin` or `false` (by name, at any path) gets neither a shell nor a command, and neither does an account past its shadow expiry date (Linux; reading `/etc/shadow` needs root, so a server without it skips the date). `/etc/shells` is not consulted, an empty shell field means `/bin/sh`, and password locking or aging does not apply to key logins. While `/etc/nologin` exists, only root gets a session, as with `sshd`.
- **Command sessions.** Commands are executed directly, not through the account's shell, so they (and therefore `age-cp`) are only allowed for a shell known to be unrestricted: `sh`, `ash`, `bash`, `dash`, `zsh`, `ksh`, `ksh93`, `mksh`, `fish`, `csh`, `tcsh`, or an empty field. The name and the symlink target are both checked, so `rbash`, `rksh`, `git-shell` and menu shells are refused; shell sessions are unaffected. `SECURITY.md` lists the limits of this check. A name without `/` is searched in the session's fixed `PATH` (below); a path is used as given, relative ones from the user's home. Both are tried only as the user, and a command that cannot be run exits 127 with a message on stderr.
- **Quiet logs.** A command's log line names the program and the number of arguments, never the arguments.
- **No key probing.** The server challenges every well-formed public key and checks `authorized_keys` only after the proof verifies, so a peer without the secret key cannot test whether a key is authorized for a user.
- **Filtered environment.** The client can set only `TERM`, `COLORTERM`, `LANG`, `LC_*` and `TZ`, and their values are checked; a terminal type that fails the check becomes `dumb`. Nothing is inherited from the server's own environment: `HOME`, `USER`, `LOGNAME` and `SHELL` come from the passwd entry, `LANG` defaults to `C.UTF-8`, and `PATH` is fixed, `/usr/local/bin:/usr/bin:/bin`, with the `sbin` directories added for uid 0. A server started with `sudo -E` or a writable directory in its own `PATH` therefore cannot change what a session runs.
- **Both ends authenticated.** The client proves possession of its AGE secret key with a keyed proof over a challenge it must unwrap, and the server proves possession of its pinned host key with a keyed proof over a challenge the client wraps to it. Comparisons are constant-time and **per-direction counters** prevent replay.
- **Bounded resources.** Connecting gives up after 10 seconds, a peer that stalls before the session starts is dropped (30 s per read, 120 s in total), and the server serves 64 connections at a time, at most 8 of them from one address. Connections that have not authenticated are capped tighter: 32 at a time, at most 3 from one address. A source is an IPv4 address or an IPv6 /64 (an IPv4-mapped address counts as IPv4). A source whose connection ends without authenticating (a timeout, a malformed handshake, a bad proof, an unauthorized key, or a drop before finishing) is refused at accept for a while, after OpenSSH's `PerSourcePenalties`: 5 s, or 30 s after a timeout, doubling with each repeat up to 10 minutes, and forgotten after 10 quiet minutes. Loopback is exempt. The table holds up to 65536 sources and does not track new ones beyond that, so an attacker with very many addresses can still hold the unauthenticated slots; restrict who can reach the port if that matters. Refusal log lines are rate-limited (one per reason per minute, with a count of the ones suppressed), and so is the line for a refused `authorized_keys` file (once per path per minute). On teardown, waits of 2 s each bound the exit, a stuck process group is sent SIGTERM and then SIGKILL, and an unresponsive one is abandoned.
- **Session limits.** Before `execve` the child lowers both the soft and the hard limit, so a session cannot raise them again: 4 GiB of address space, 24 h of CPU time, 1024 processes.
- **Login accounting.** When the server runs as root on glibc x86_64 Linux, shell sessions are recorded in utmp and wtmp, so `who`, `w` and `last` show them. Command sessions are not recorded, and a failure to record is logged at debug level and does not stop the session.
- **Secrets in memory.** On Linux all three programs mark themselves non-dumpable at startup (`PR_SET_DUMPABLE`), so no core dump is written and another process of the same user cannot `ptrace` them or read their memory. Sessions are unaffected, since `execve` resets the flag. Ephemeral private keys, X25519 shared secrets, wrap secrets and the auth challenge are wiped once used; copies the runtime made along the way are not.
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
