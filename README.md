# agesh

**A post-quantum remote shell and file copy tool.**

agesh does the job of SSH using [age](https://age-encryption.org/) keys. It uses X-Wing (ML-KEM-768 + X25519) and ChaCha20-Poly1305, with no certificates and no classical fallback.

| Binary | Purpose |
|--------|---------|
| `agesh-server` | Server |
| `agesh` | Shell client |
| `age-cp` | File copy (rsync protocol over agesh) |

## Install

### Debian package

Download the `.deb` from [Releases](https://github.com/dirless/agesh/releases), then:

```sh
sudo apt install ./agesh_<version>_amd64.deb   # or arm64
```

This installs the three binaries and starts `agesh-server` as a systemd service on port 2202.

- Config: `/etc/agesh/agesh-server.toml`. Run `sudo systemctl restart agesh-server` after editing it.
- Logs: `journalctl -u agesh-server`, which also shows the host key fingerprint.
- Host key: `/etc/agesh/host_key`. `apt purge` deletes it, so clients would have to pin a new one.

Upgrading the package restarts the service and ends open sessions.

### Static binaries

[Releases](https://github.com/dirless/agesh/releases) also have static Linux binaries for x86_64 and aarch64. To verify a download:

```sh
gh attestation verify <file> --repo dirless/agesh
```

### From source

Requires Crystal 1.20.0 or later.

```sh
just build           # agesh-server and agesh
shards build age-cp  # age-cp (needs zlib)
```

`age-cp` links zlib (`zlib1g-dev` on Debian) for the rsync protocol's legacy
deflate compression; its zstd support is pure Crystal (`zstd.cr`).
The server and the `agesh` client do not use them.

## Quick start

**1. On the client**, create a key pair:

```sh
agesh keygen         # writes ~/.age/identity and ~/.age/identity.pub
```

**2. On the server**, authorize the public key:

```sh
mkdir -p -m 700 ~/.age
echo "age1pq1..." >> ~/.age/authorized_keys
chmod 600 ~/.age/authorized_keys
```

**3. Start the server** (not needed with the Debian package):

```sh
agesh-server
```

**4. Connect:**

```sh
agesh user@host
```

The first connection saves the server's host key in `~/.age/known_hosts`. Compare the printed fingerprint with the one the server shows at startup.

## Usage

### Shell

```sh
agesh [user@host[:port]] [-p PORT] [-i IDENTITY] [-H KNOWN_HOSTS] [--strict-host-keys]
```

The user defaults to `$USER` and the port to 2202. With `--strict-host-keys`, unknown servers are refused instead of saved.

### File copy

```sh
age-cp file.txt user@host:dest/
age-cp user@host -- command [args...]
```

`age-cp` runs the rsync protocol itself, so neither end needs `rsync` installed.
The far end runs `age-cp --rsync-server`. Copies use `-az` by default; device
nodes and fifos are copied only with `-D`. Options
are rsync's own (`-P`, `--no-compress`, `--delete`, `--exclude`, `--bwlimit`, ...); options it does not carry are
refused by name. `--progress` shows overall progress. For a host that has only
the stock rsync, use `--rsync-path=rsync`. `rsync --rsh=age-cp` still works, and
needs `rsync` on the far end.

### Server

```sh
agesh-server [-b ADDRESS] [-p PORT] [-k HOST_KEY] [-c CONFIG] [--ipv6]
```

| Option | Effect |
|--------|--------|
| `--allow-users`, `--allow-groups` | Only these may log in (comma-separated) |
| `--deny-users`, `--deny-groups` | These may not log in |
| `--no-root-login` | Refuse root |
| `--no-locked-logins` | Refuse accounts with a locked password |
| `-t`, `--check-config` | Check the config and exit |

By default, **any account with an authorized key can log in, including root**.

Settings can also go in a TOML file passed with `-c`. See [`agesh-server.toml.example`](agesh-server.toml.example). Command-line options override the file.

## Troubleshooting

If a login is refused, check the server log. Common causes:

- `~/.age`, `authorized_keys`, the home directory or any directory above it is
  writable by other users.
- The key is not an `age1pq1...` key. Classical `age1...` keys are not supported.
- The account is expired, or its shell is `nologin` or `false`.
- `age-cp` only: the account has a restricted or unusual shell.

## More information

- [PROTOCOL.md](PROTOCOL.md): how the protocol works, security design and limitations
- [SECURITY.md](SECURITY.md): how to report a vulnerability

## Development

```sh
just spec                             # tests
just lint                             # format check and ameba
git config core.hooksPath .githooks   # pre-commit checks
```

## License

Apache-2.0
