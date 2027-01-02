# Security policy

## Reporting a vulnerability

Please do not open a public issue for security problems. Use GitHub's private
vulnerability reporting instead: go to the **Security** tab of this repository
and choose **Report a vulnerability**. This opens a private advisory that only
the maintainers can see.

Please include the affected version or commit, a minimal reproduction (a
handshake transcript, an identity file, or a spec that shows the problem), and
the impact you expect.

Reports of these kinds are especially welcome:

- Authenticating as a client or server without holding the private key.
- A forged, replayed or reordered record being accepted, or plaintext being
  accepted before authentication.
- Escaping the privilege drop when the server runs as root, or a forked child
  regaining the server's credentials.
- Terminal handling that leaves the tty in raw mode or captures more input than
  intended after a dropped connection.
- Parser crashes, unbounded allocation, or resource exhaustion from
  unauthenticated connections.

## Supported versions

Fixes are made on the latest release only. Please update before reporting, and
say which version you tested.

## Known historical exposure

A classical test key (`AGE-SECRET-KEY-1...`) was committed to `.age/identity`
during the first round of testing and is still reachable in the published git
history (commit `472c088`). Rewriting published history would break every
existing clone, so it is left in place. It cannot authenticate to agesh: the
protocol is post-quantum only and classical keys are refused. The CI
`secret-scan` job (gitleaks, `.github/workflows/ci.yml`) scans the full git
history on every push to `main` and every pull request against `main`, so a
leaked secret is caught before it lands again; the key above is allowlisted in
`.gitleaks.toml` so the history scan stays green.

## Threat model

agesh protects against an attacker who can observe and modify the network. It
does not protect against one who already controls the client or server host,
the user's shell, or `~/.age/authorized_keys`. See [PROTOCOL.md](PROTOCOL.md)
for the design and its known limitations.

The server assumes `/etc/passwd` and `/etc/group` are on the local filesystem:
it stats and reads them directly on its own thread rather than through the
bounded helper threads that carry the name-service lookups (the readers run
on those helpers too, and nesting them in the same pool could exhaust it). A
hung `/etc` mount is therefore a host precondition that can stall connections,
not something a peer can trigger remotely.

A connection that is partitioned silently — a NAT timeout, a pulled cable, a
black-holed route — delivers no FIN or RST, so both ends run TCP keepalive.
The server gives up on a client that went quiet after about two minutes of
probes; the client gives up on a black-holed server after about thirty seconds
(15 s idle, then 3 probes 5 s apart), restores the terminal from raw mode and
exits non-zero. An idle session therefore cannot hold the client's tty raw
indefinitely, and a live but idle peer's kernel answers the probes, so it is
never cut off.

### Logging

Successful-auth lines are deliberately unthrottled: a valid key holder can
produce one success line (and the full login cost) per connection. That line
is the per-login forensic audit record, the analogue of sshd's `Accepted
publickey`; the key is revocable and the connection caps and KEM cost bound
the rate, so it is not treated as a denial-of-service vector. Failed-attempt
and refusal lines are throttled; success lines are not. See
[PROTOCOL.md](PROTOCOL.md) for the rate-limit rules.

### File copy

`age-cp` parses the peer's rsync protocol with the `openrsync-crystal-core`
library, on both ends of a direct copy. The peer is an authenticated agesh
session, but the copy still trusts its bytes as little as the protocol allows:

- Names and link targets are capped at 4096 bytes, and a received name is
  checked against the destination before anything is created below it.
- The library refuses a read longer than its allocation ceiling (`max_alloc`,
  1 GiB by default) before allocating. That default is the one in force:
  `age-cp` never sends the switch, and the far-end copy server rejects
  `--max-alloc` entirely -- both the bare option and the `--max-alloc=...`
  spelling -- before the rsync core runs, so a crafted command line cannot
  drop the per-read caps or lift the file list's ceiling.
- A receiver's block list is bounded per requested file: the sending end holds
  at most 1,048,576 of its rows -- about 130 to 160 MB of blocks -- and parses
  at most that many, whatever total the list describes. A list declaring more
  rows is not held at all: the rows are drained without being retained and the
  file is sent whole instead, so a destination basis larger than about 128 GiB
  still copies, just without delta compression. The wire bounds cap any single
  list at 16,777,216 rows, which is the most a peer can make one file's drain
  read, and a block shorter than the builder's 700-byte minimum is refused
  wherever the file's size is named, which the sender always does.
- Symbolic links are written as sent unless `--safe-links` is given, the same
  as stock rsync. A link that points outside the destination can be created, and
  a name below it is never written through it. Pass `--safe-links` when the
  source is not trusted: it drops a link whose target could leave the tree.
- Device nodes, fifos and sockets are created only with `-D`
  (`--devices`/`--specials`), unlike stock rsync, whose `-a` carries them. The
  default leaves them out, so a pull from a server that is not trusted cannot
  plant device nodes that persist or fifos whose predictable name wedges a
  later `open(O_WRONLY)` by other tools. Pass `-D` when the source is trusted
  and the nodes must come through; creating a device node needs the receiving
  end to be root anyway.
- Native compression and checksum libraries (`liblz4`, `libxxhash`) are not
  loaded by default: the copy path uses pure-Crystal implementations, and a
  build that wants the host libraries must opt in with `-Dallow_native_dlopen`.
  The opt-in loads them only from absolute system paths (`/lib`, `/usr/lib`,
  multiarch directories), never by bare soname through `LD_LIBRARY_PATH`.
- Peer text the copy prints — a name the far end listed, an error the core
  raises over one, and in a direct copy the far end's own stderr records —
  goes through `Sanitize` before it reaches a terminal: control characters
  become `?` and text past 4096 characters is clipped, so a hostile name
  cannot move a cursor, spoof a colour, write to a clipboard or forge a log
  line. Error lines are single-line reports, so a newline folds like any
  other control character; a direct copy's stderr records keep their line
  breaks — each line is sanitized on its own — because those are the far
  end's diagnostics. Only the explicit `age-cp host -- command` tunnel is
  the exception: it proxies the remote command's stderr as it is, the way a
  shell session carries its output, because that command is the one the
  user ran. The tunnel rsync itself starts through `--rsh` runs
  `rsync --server`, whose diagnostics quote remote file names, so that
  stderr is sanitized like a direct copy's.
- A direct copy that finished its protocol waits up to thirty seconds for the
  far end to end the session. TCP keepalive cannot cut off a far end that
  stays alive but never ends the session, since its kernel answers the
  probes; that deadline bounds the wait, and a copy that runs past it exits
  non-zero like any failed copy.
