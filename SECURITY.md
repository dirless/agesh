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

Releases from 0.8.0 on carry build provenance attestations; the README
shows how to check one with `gh attestation verify`. `SHA256SUMS` alone only
catches corruption.

Fixes are made on the latest release only. Please update to the newest
version before reporting, and say which version you tested.

Versions before 0.7.0 are not supported; do not run them. 0.6.x uses
classical X25519 keys and key exchange only, which a future quantum computer
can break, including sessions recorded today. Versions before 0.6.2 also
predate the security hardening, and their releases and tags have been removed.

## Scope

agesh is a remote shell that encrypts its transport with age's post-quantum
primitives (X-Wing: ML-KEM-768 + X25519, HKDF-SHA256, ChaCha20-Poly1305)
implemented by the `age-crystal` shard, plus SHA-256 and HMAC-SHA256 for the
handshake hashes, proofs and key confirmation. Protocol version 11 is the only
one spoken; there is no classical mode, no negotiation and no fallback. The
threat model is an attacker who can observe and modify the network, not one who
already controls the client or server host, the user's shell, or the
`~/.age/authorized_keys` file.

How a connection is protected in protocol 11:

- **Key exchange.** The client sends an ephemeral X-Wing encapsulation key and
  a nonce, and the server returns the ciphertext. The ephemeral seed is wiped
  right after decapsulation.
- **Host authentication.** The server announces its long-term X-Wing host key
  (`~/.age/host_key`). The client seals a challenge to it whose plaintext is
  the relay binding H1 = SHA-256(label, version, nonce, ephemeral key,
  ciphertext, host key). The server answers with a proof only after the opened
  plaintext equals H1 in constant time, so only the holder of the host key can
  answer, and a relay that splices two connections fails because each leg has
  its own H1. The client pins the full host key in `~/.age/known_hosts`.
- **H2.** H2 = SHA-256(label, H1, host challenge ciphertext, host proof), taken
  after the host confirmation. The auth challenge, the auth proof and the key
  confirmation all bind H2. All hashed fields have a fixed length.
- **Key schedule.** For each wrap, `prk = HKDF-Extract(SHA-256(enc ||
  recipient key), shared secret)`, then a wrap key and a separate proof key by
  HKDF-Expand under distinct labels. The proofs are HMACs under the proof key,
  never under the raw KEM secret, and nothing derived from a secret is sent
  unless the AEAD opened. A wrap uses a zero nonce, once per key.
- **Transport key.** HKDF over `ss_ephemeral || ss_host` with H2 as the salt.
  Even a flaw in the explicit host proof leaves the two ends with different
  keys. A raw KEM secret is never used as a key.
- **Client authentication.** The server seals a random challenge and H2 to the
  client's `age1pq1` key; the challenge is never sent in the clear. The client
  answers with an HMAC under the proof key, so it needs the secret key. The
  server then returns a key confirmation over H2.
- **Labels.** Every label is in the `age-terminal.org/v11/` namespace, distinct
  from age's, so an age file stanza cannot be presented as a challenge, and the
  host and auth wraps do not open as each other.
- **Exact sizes and caps.** Every handshake and auth message has an exact
  length, and each is read with a cap at that size (2 to 2337 bytes) instead of
  the 64 KiB data-channel cap, so an unauthenticated peer cannot make the
  server read or allocate more. An auth request's key is capped at 1959
  characters before decoding. Keys are accepted only as `age1pq` (1216 bytes)
  or `AGE-SECRET-KEY-PQ-` (32 bytes); classical keys are refused at every
  parsing site.
- **Uniform errors.** Every X-Wing call that sees a peer value (a ciphertext,
  an encapsulation key, a peer or host key) turns any failure into one error
  without a backtrace, and a failing connection counts towards the penalty box.

Caveats on the post-quantum code. `age-crystal` has had no independent audit and
does not guarantee constant-time behaviour. agesh pins version 0.9.0, which has
the 0.7.1 fix for the known secret-dependent branches in ML-KEM
(GHSA-h93f-hjfg-343f), wipes more intermediate secrets, checks the hash inside an
ML-KEM decapsulation key, and is tested against the Project Wycheproof vectors
and with ctgrind-style CI checks. None of that is a proof. Keeping X25519 in the hybrid
protects against an ML-KEM flaw only against a classical attacker; against a
quantum attacker everything rests on ML-KEM and its implementation. agesh itself
has not had an independent audit either.

Pre-authentication cost, measured on a release build on the development
machine: the server side of a handshake takes about 1.1 ms (encapsulation,
opening the host challenge with the cached host key, hashing) and an
authentication about 0.6 ms. The penalty box charges every connection that ends
unauthenticated, so these costs are bounded per source.

Known limitation: pinning is trust-on-first-use. The very first connection to a
server, made over a network an attacker fully controls, can be answered by that
attacker, who then becomes the pinned key. Compare the host key out of band
(`agesh-server` prints its fingerprint and key at startup and the client prints
the fingerprint when it pins) if first contact is not trusted, or connect with
`--strict-host-keys` (`AGESH_STRICT_HOST_KEYS=1`), which refuses a server that
has no pin yet. The fingerprint is a short digest for display only; the pin is
the full key and is the only thing compared.

Forward secrecy of the transport. Each direction replaces its record key after
every 32 records by HKDF-SHA256 of the old key (label
`age-terminal.org/v11/ratchet`), in step on both ends, and overwrites the old
one in place; the confirmation key is wiped by the first ratchet. Someone who
obtains the keys of a running session can read the records from the current
batch of at most 32 onward, and everything after it until the next rekey,
because the ratchet is deterministic. A rekey mixes in fresh key material: the
client sends a new ephemeral X-Wing encapsulation key, the server answers with
the ciphertext, and each direction replaces its key by HKDF-SHA256 with the
exchange's shared secret as input, its old key as salt and a hash of the
exchange (label `age-terminal.org/v11/rekey`) as context, switching at a
defined record so that records in flight open with the right key. The client
starts one after an hour or 4 GiB of records sent and received, whichever comes
first, and not sooner than 10 s after the last; the server refuses a request
that comes within 5 s of the previous one or while one is in flight, and ends
the session on a malformed or unexpected rekey record. Once the client's input
has ended the server reads nothing more, so the output of a command that keeps
running after that (`age-cp host -- command < /dev/null`) gets no further
rekey; an `age-cp` copy through rsync keeps its input open until the end.
Otherwise someone who read the keys once and did not stay is locked out again
at the next rekey. It does not help against an attacker who stays in the
process's memory or who takes over the connection with the keys they have: the
exchange is authenticated only by the current keys, and the client's ephemeral
seed is in its memory during an exchange (it is wiped right after
decapsulation). The rekey records are padded (2048 and 128 bytes), so an
observer sees an exchange about every hour (or sooner under heavy traffic);
they do not follow keystrokes, bypass the pacer and do not open its window. It
protects earlier traffic, not later traffic until the next rekey, and it does
not protect against a leak of the transport key itself before the first ratchet
(the first 32 records, which hold the authentication). A record that fails to
open ends its session. The handshake's own forward secrecy rests on the
ephemeral X-Wing key, whose seed is wiped after decapsulation.

Traffic analysis, what is hidden and what is not. In a shell session every
record is padded to a bucket size (128 to 4096 bytes) in both directions, and
each end sends one smallest-bucket record per 20 ms while its window is open:
the client's from input until a random 1 to 2 s after the last keystroke, the
server's from any client record until 250 ms after the last. An observer then
cannot read keystroke timing or tell an echo from no echo (a password prompt)
from the answer to chaff, for input and output that fit the smallest bucket
(124 bytes). Known limitations: output or input that does not fit it (a paste,
command output) is sent at once, so its size, to the bucket, and its timing are
visible, and a payload over 4092 bytes goes out unpadded. The start of a typing
burst (the first keystroke is sent at once, and the first reply follows within
a tick), the length of the window, and the session's start and total duration
are visible. Command sessions (`age-cp`) are padded but not paced: every record
whose payload fits a bucket (128 to 4096 bytes in doubling steps, then steps of
4 KiB up to a whole 64 KiB record) goes out padded, in both directions. That
covers the short last record of a burst, stderr, the exit status, the end of
the session and the heartbeat, so the exact size of a small file or of the last
piece of a large one is not visible; a full read of 64 KiB stays an ordinary
record and keeps the zero-copy path. The three largest payload sizes (65517 to
65519 bytes, a full read being the last) fit no bucket and go out as they are.
Padding adds less than 4 KiB to a record. What an observer still sees of a
copy: the approximate volume (to within the buckets and the number of full
records), its timing and duration, which records follow each other quickly, and
nothing is hidden by chaff, since a bulk copy cannot afford constant-rate
traffic. The session setup and ready messages, which carry the command's
argument list, are not padded, so the length of the command line (and with it
the length of the paths) is visible. Shell session chaff costs about 50 records
of 148 bytes a second per direction while a window is open. The server's
heartbeat of empty data records, sent only while a write to the child is
stalled, is padded to the smallest bucket. The host key is sent in the clear,
so an observer can also recognise a server. A client that holds a valid key can
send chaff and cause the server to answer at the same fixed rate for as long as
it keeps sending, at no cost in memory or log lines; the answer stops 250 ms
after it does.

Known limitation: blocking lookups. The server handles every connection on one
thread, and the lookups of the passwd, group and shadow databases and the read
of `~/.age/authorized_keys` can block for as long as a directory service (glibc
with LDAP or SSSD) or a hung mount (a home directory on FUSE or NFS, which a
local user can make for themselves) likes. They therefore run on helper threads
with a 5 second timeout, and a lookup that fails, times out or finds every
helper busy refuses that login (and logs it, at most once a minute per kind);
sessions that are already running are not touched. The helpers are plain
detached pthreads that the garbage collector does not know, so one stuck in an
uninterruptible wait cannot freeze a collection, and they hold no memory or
descriptor the session child needs. At most 16 are alive at once, one user (or
home owner) may have 4 at a time and has no new one while an earlier one of
theirs is still stuck; further calls wait for a turn within the same 5 seconds.
Four of the 16 are reserved: only a call for an account that has an entry in
`/etc/passwd` (the server reads that file itself, matching the name exactly
and, for the calls made once the account is known, the uid; the parsed table is
kept until the file changes) may take them, and only when no general helper is
free; one user (or home owner) may hold at most 2 of them. The file only picks
the lane: the account still comes from the name service call, so who may log in
is decided as before. While the directory service is down, a peer with any key
(the lookup comes after the proof, which a throwaway key passes) can keep the
12 general helpers busy by asking for different unknown names, but local
accounts, root among them, still log in. The group list of a session is the one
lookup a local account can still hang on, because glibc asks every configured
source for it: it never takes a reserved helper and has a key of its own, so a
stuck one does not block that account's key file or shadow lookup. When it
fails to finish for a local account (the name, uid and gid all match the local
entry), the session gets the groups that `/etc/group` names (the primary group
and every group that lists the account as a member) and a warning is logged, at
most once a minute; that can only be fewer groups than the directory would
give. If `/etc/group` cannot be read, or the call finished with an error, the
session is refused as before. What remains: a stuck helper keeps its thread,
its descriptor and a few KiB until the kernel lets it go; accounts that only
the directory knows are still refused for as long as a peer keeps the general
helpers busy; a local user who hangs their own home (a FUSE or NFS mount) can
use the reserved helpers within the caps (2 for the key file, and others for
the shell and similar lookups), which takes them from the other local accounts
for as long as the mount hangs; with `--allow-groups` or `--deny-groups` a
hanging directory still refuses the login, because a group check against a list
that may be short cannot be trusted, so the group fallback is never used by the
access policy; and a session started during an outage has fewer groups than
usual. Sessions that are already open keep running and the server keeps
accepting and refusing connections. The refusals that follow a valid proof
(unknown user, no key file, refused key file, key not listed, failed lookup)
are all sent at a multiple of 300 ms after the proof, so their timing does not
tell a peer which accounts exist; a lookup that takes longer than that is
answered at the next multiple. Success is not delayed. The wait ends if the
connection is closed, so the pre-authentication deadline and the slot
accounting still hold. The refusal cannot hide a difference that is larger than
the timeout (a stuck lookup shows as a refusal after about 5 s); that only
happens while something is broken.

Known limitation: sessions die with the thread that forked them. `PR_SET_PDEATHSIG`
fires when the forking thread ends, not the process. The server forks only from
the main thread, and logs an error (at most once a minute) when it finds itself
forking from another, but it does not refuse the session.

## Which accounts get a session

The operator can restrict logins with `--allow-users`, `--allow-groups`,
`--deny-users`, `--deny-groups`, `--no-root-login` and `--no-locked-logins`
(see the README). Without them, any account with a usable key file may log in,
root included, and so may an account locked with `passwd -l` (a shadow
password starting with `!`): that is allowed by default because `useradd`
creates key-only accounts that way. `--no-locked-logins` refuses them, and
refuses when the shadow entry cannot be read; it is Linux only.
There is no PAM: PAM account and session modules (`pam_access`,
`pam_faillock`, `pam_limits`, `pam_systemd` and the like) do not apply to
agesh sessions.

Names are compared as the account's own record spells them, not as the client
did, so a directory service that ignores case does not open a way around a deny
list. When a deny-group list is set and the account's groups cannot be resolved,
the login is refused. One case cannot be told: glibc's group listing leaves out,
without an error, the groups of a directory service that is down. Where a deny
group lives in a directory, deny the users by name as well or use an allow list.

Unless the server runs with `--no-locked-logins`, locking a password (`passwd -l`,
`usermod -L`) does not stop key logins. To shut one account out, expire it
(`chage -E 0`), give it the shell `nologin`, or remove its `authorized_keys`.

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
time (README, Bounded resources), which throttles repeated attempts. The
phase before authentication is cut off after 15 s (10 s per read), and when the
32 unauthenticated slots are full a new connection evicts the oldest one of the
heaviest source instead of being refused, so silent peers cannot lock out
logins. The same happens when all 64 connection slots are taken, as long as one
of them has not authenticated; 64 authenticated connections do refuse a
newcomer. A limit that remains: a flood faster than the logins (many addresses,
each reconnecting at once) can still evict a login that is in progress, which
then has to be retried.
A peer with very many addresses can also still fill the penalty table (it drops
the entries ending soonest), so restrict who can reach the port if that matters.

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
