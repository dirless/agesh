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
shard, plus SHA-256 from Crystal's standard library for the handshake
transcript; it has not had an independent security audit. The threat model is
an attacker who can observe and modify the network, not one who already
controls the client or server host, the user's shell, or the
`~/.age/authorized_keys` file. Authentication is bound to the handshake: the
server puts a transcript of both ephemeral public keys beside the challenge it
wraps to the client's key, and the client's proof covers the same transcript, so
a relay that splices two connections fails. Host key pinning is still not
implemented: authorized keys identify who may connect, not which server a client
is talking to, and nothing proves a server's identity to the client.
