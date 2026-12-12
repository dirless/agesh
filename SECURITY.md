# Security policy

## Reporting a vulnerability

Please do not open a public issue for security problems. Use GitHub's private
vulnerability reporting instead: go to the **Security** tab of this repository
and choose **Report a vulnerability**. This opens a private advisory that only
the maintainers can see.

Useful details: the affected version or commit, a minimal reproduction (a
handshake transcript, an identity file, or a spec that shows the problem), and
the impact you expect.

Reports of the following kinds are especially welcome:

- Weaknesses in the handshake, key derivation, or challenge-response
  authentication that let a client or server authenticate without holding the
  private key.
- Broken encryption on the transport: a forged record accepted, a replayed or
  reordered record accepted, or plaintext accepted before authentication.
- A compromised or misconfigured client/server escaping the intended privilege
  drop when the server runs as root, or a forked child regaining the server's
  credentials.
- Terminal handling that leaves the user's tty in raw mode or captures more
  input than intended after a dropped connection.
- Denial of service: parser crashes or unbounded allocation on malformed
  frames, or resource exhaustion from unauthenticated connections.

## Supported versions

Fixes are made on the latest release only. Please update to the newest
version before reporting, and say which version you tested.

Versions before 0.6.2 are not supported; do not run them. Many predate the
security hardening, and their releases and tags have been removed.

## Scope

agesh is a remote shell that encrypts its transport with age primitives
(X25519, HKDF-SHA256, ChaCha20-Poly1305) implemented by the `age-crystal`
shard, plus SHA-256 and HMAC-SHA256 for the handshake transcript and key
confirmation; it has not had an independent security audit. The threat model is
an attacker who can observe and modify the network, not one who already
controls the client or server host, the user's shell, or the
`~/.age/authorized_keys` file.

Both ends are authenticated. The client proves possession of the AGE secret key
with an HMAC keyed by the shared secret of an AGE wrap it must unwrap; the
challenge itself is never sent in the clear. The server proves possession of its
long-term host key (`~/.age/host_key`) by unwrapping a challenge the client wraps
to it and answering with an HMAC keyed by the shared secret of that wrap, and the
client pins that key in `~/.age/known_hosts`. A relay that
splices two connections fails, because the transcript covers the protocol
version, both ephemeral keys, the host key and a client nonce, and each leg has
its own transcript.

The challenge wraps reuse age's X25519 construction with agesh's own HKDF
labels, one for the client challenge and one for the host challenge, so an
identity also used for age files cannot be fed an age file stanza as a
challenge (protocol version 8).

Known limitation: pinning is trust-on-first-use. The very first connection to a
server, made over a network an attacker fully controls, can be answered by that
attacker, who then becomes the pinned key. Compare the host key out of band
(`agesh-server` prints it at startup and the client prints it when it pins it) if
first contact is not trusted, or connect with `--strict-host-keys`
(`AGESH_STRICT_HOST_KEYS=1`), which refuses a server that has no pin yet.

## Which accounts get a session

The operator can restrict logins with `--allow-users`, `--allow-groups`,
`--deny-users`, `--deny-groups` and `--no-root-login` (see the README).
Without them, any account with a usable key file may log in, root included.
There is no PAM: PAM account and session modules (`pam_access`,
`pam_faillock`, `pam_limits`, `pam_systemd` and the like) do not apply to
agesh sessions.

A key in `~/.age/authorized_keys` is not enough when the account's shell is
`nologin` or `false`, or its shadow expiry date has passed: shell and command
sessions are both refused. While `/etc/nologin` exists, every account other
than root (uid 0) is refused, as `sshd` does. The file's contents are not sent
to the client.

Commands are executed directly, not through the account's shell, so a command
session (which `age-cp` uses) is only allowed when the shell is known to be
unrestricted: `sh`, `ash`, `bash`, `dash`, `zsh`, `ksh`, `ksh93`, `mksh`,
`fish`, `csh` or `tcsh`, or an empty field (`/bin/sh`). Both the name in the
passwd entry and the file it resolves to through symlinks are checked, and
`rbash`, `rksh`, `git-shell`, menu shells and anything else are refused. This
goes by name: a restricted shell copied or hard linked under a listed name, or
a wrapper script called `bash`, is not detected. Restrictions applied elsewhere,
such as in startup files, do not apply to commands either. Shell sessions run
the account's shell and are not subject to this list.

## Unauthenticated peers

Proving possession only proves that a client holds the key it named, and anyone
can generate a key, so any peer can get past the proof and cause one passwd
lookup and one `authorized_keys` read per connection. A source whose connection
ends without authenticating is penalized and refused at accept for a growing
time (README, Bounded resources), which throttles repeated attempts. A peer
with very many addresses can still hold the 32 unauthenticated slots and delay
new logins; restrict who can reach the port if that matters.

## Copying files

The copy path executes the remote command without a shell, so a remote path is
one argument rather than shell text. rsync, however, shell-escapes the remote
path when it builds a command line for a shell, and those backslashes reach the
remote rsync literally: a request for `/tmp/a b;c` would create or overwrite a
file named `/tmp/a\ b\;c`. Direct mode (`age-cp source user@host:dest`, which
builds the remote `rsync` argument vector itself) therefore always passes
`--protect-args` (`-s`). Pass `-s` yourself when you drive rsync through an
`age-cp` tunnel (`rsync -s --rsh="age-cp ..."`), or a remote path holding a
space, a glob character or a semicolon can name a file you did not ask for.

A copy is only reported as successful when the local side succeeded too. If
reading the local input or writing to local stdout or stderr fails, `age-cp`
stops the transfer, cancels the other direction by closing the connection, and
exits non-zero with an error — even when the remote command reported exit
status 0 — because the bytes that could not be read or written were lost.
