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

`authorized_keys` is one `age1...` key per line; `#` comments allowed. The server refuses
an `authorized_keys` file, or a `~/.age` directory, that another user could edit (the same
rule as `sshd`'s `StrictModes`), so tighten them if an upgrade starts rejecting a key that
used to work:

```sh
chmod 700 ~/.age && chmod 600 ~/.age/authorized_keys
```

## Usage

### Server

```sh
agesh-server [-b 0.0.0.0] [-p 2202] [-k ~/.age/host_key]
```

On first start the server generates a long-term host key (`~/.age/host_key`, 0600).
Clients pin its public half, so the key must stay stable across restarts.

### Shell client

```sh
agesh user@host [-p 2202] [-i ~/.age/identity] [-H ~/.age/known_hosts]
```

Authenticates with your identity over the encrypted channel and opens a remote shell in raw terminal mode. The first connection to a server pins its host key in `~/.age/known_hosts`; a later connection that presents a different key is refused.

### File copy

```sh
age-cp [-l user] [-p 2202] [-i ~/.age/identity] [--progress] [--debug] SRC user@host:DEST
```

Wraps `rsync` (required on both ends), tunneling it over an authenticated agesh session. Unrecognized flags pass through to rsync; `--progress` shows a transfer bar. A bare `--` ends age-cp's own flags, and everything after it runs as the remote command, word for word. `~/` in `DEST` resolves relative to the remote home.

## Protocol

The wire protocol is version 4, and either side refuses a peer that announces another. Each connection runs five phases: **version exchange** → **authenticated X25519 key exchange** (HKDF transport key, server host key proof) → **challenge-response auth** → **session setup** (PTY + shell, or a command's argv for `age-cp`) → **encrypted data channel** (per-record ChaCha20-Poly1305, separate counter per direction).

The exchange is committed to before anything else: both sides hash the protocol version, both ephemeral public keys, the server's host key and a client nonce into a transcript. The server announces its long-term host key and must then unwrap a challenge addressed to it, so only the real server can answer; the client pins that key. The auth challenge never travels in the clear, and the client's proof is an HMAC keyed by the AGE-wrap shared secret, so it needs the AGE secret key rather than just the public values. A relay that splices two handshakes fails, since each leg has its own transcript.

## Security

- **No shell.** The server `fork`s and calls raw `LibC.execve`; a command's arguments arrive as a list and are never re-tokenized, so a path with spaces or quotes survives. No `system()`, backticks or `Process.run`.
- **Fork-safe child.** All Crystal allocations happen pre-fork; the child uses only `LibC`. It closes every inherited descriptor above 2, the descriptors it creates are close-on-exec, and SIGPIPE is reset before `execve`.
- **Both ends authenticated.** The client proves possession of its AGE secret key with a keyed proof over a challenge it must unwrap, and the server proves possession of its pinned host key by unwrapping a challenge the client wraps to it. Comparisons are constant-time and **per-direction counters** prevent replay.
- **Bounded resources.** Connecting gives up after 10 seconds, a peer that stalls before the session starts is dropped (30 s per read, 120 s in total), and the server serves 64 connections at a time, at most 8 of them from one address.
- **Minimal surface.** No OpenSSL, no certificates, no SSH daemon.

## Tests

```sh
crystal spec   # or: just spec
just lint      # format check + ameba
git config core.hooksPath .githooks   # enable the ameba/warnings pre-commit gate
```

## License

Apache-2.0
