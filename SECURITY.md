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

## Threat model

agesh protects against an attacker who can observe and modify the network. It
does not protect against one who already controls the client or server host,
the user's shell, or `~/.age/authorized_keys`. See [PROTOCOL.md](PROTOCOL.md)
for the design and its known limitations.
