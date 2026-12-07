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
to it, and the client pins that key in `~/.age/known_hosts`. A relay that
splices two connections fails, because the transcript covers the protocol
version, both ephemeral keys, the host key and a client nonce, and each leg has
its own transcript.

Known limitation: pinning is trust-on-first-use. The very first connection to a
server, made over a network an attacker fully controls, can be answered by that
attacker, who then becomes the pinned key. Compare the host key out of band
(`agesh-server` prints it at startup) if first contact is not trusted.
