# agesh

**AGE-encrypted remote shell and file copy.**

Secure remote access using [age](https://age-encryption.org/) (X25519 + ChaCha20-Poly1305) instead of SSH's transport. Public keys in `~/.age/authorized_keys` authenticate users, with no CA and no certificates.

Three binaries: `agesh-server` (server), `agesh` (shell client), `age-cp` (file copy over rsync).

## Build

```sh
just build                                    # agesh-server + agesh (release)
crystal build src/cli/copy_main.cr -o bin/age-cp   # age-cp
```

Requires Crystal >= 1.20.0 and the `age-crystal` shard (see `shard.yml`).

## Setup

```sh
agesh keygen                                  # client: creates ~/.age/identity{,.pub}
echo "age1..." >> ~/.age/authorized_keys       # server: authorize a client key
```

`authorized_keys` is one `age1...` key per line; `#` comments allowed.

## Usage

### Server

```sh
agesh-server [-b 0.0.0.0] [-p 2202]
```

### Shell client

```sh
agesh user@host [-p 2202] [-i ~/.age/identity]
```

Authenticates with your identity over the encrypted channel and opens a remote shell in raw terminal mode.

### File copy

```sh
age-cp [-l user] [-p 2202] [-i ~/.age/identity] [--progress] [--debug] SRC user@host:DEST
```

Wraps `rsync` (required on both ends), tunneling it over an authenticated agesh session. Unrecognized flags pass through to rsync; `--progress` shows a transfer bar. A bare `--` ends age-cp's own flags, and everything after it runs as the remote command, word for word. `~/` in `DEST` resolves relative to the remote home.

## Protocol

The wire protocol is version 3, and either side refuses a peer that announces another. Each connection runs five phases: **version exchange** → **X25519 key exchange** (HKDF transport key) → **challenge-response auth** → **session setup** (PTY + shell, or a command's argv for `age-cp`) → **encrypted data channel** (per-record ChaCha20-Poly1305, separate counter per direction).

Authentication is bound to the handshake: both sides hash the two ephemeral public keys into a transcript, the server's AGE-wrapped challenge carries that transcript next to the random challenge, and the client's proof hashes the challenge and the transcript. A relay that splices two handshakes fails, since each leg has its own transcript.

## Security

- **No shell.** The server `fork`s and calls raw `LibC.execve`; a command's arguments arrive as a list and are never re-tokenized, so a path with spaces or quotes survives. No `system()`, backticks or `Process.run`.
- **Fork-safe child.** All Crystal allocations happen pre-fork; the child uses only `LibC`. It closes every inherited descriptor above 2, the descriptors it creates are close-on-exec, and SIGPIPE is reset before `execve`.
- **Bound authentication.** The challenge and the proof both cover the handshake transcript, so a splicing relay fails; comparisons are constant-time and **per-direction counters** prevent replay.
- **Bounded resources.** Connecting gives up after 10 seconds, a peer that stalls before the session starts is dropped after 30, and the server serves 64 connections at a time, refusing the rest.
- **Minimal surface.** No OpenSSL, no certificates, no SSH daemon.

## Tests

```sh
crystal spec   # or: just spec
just lint      # format check + ameba
git config core.hooksPath .githooks   # enable the ameba/warnings pre-commit gate
```

## License

Apache-2.0
