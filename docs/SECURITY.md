# wssh security model

This document covers stage 2: Ethereum and Solana wallets, `--flow server`
(default) and `--flow client`.

## What a signature means

The wallet signs a short text message, with EIP-191 `personal_sign` for
Ethereum and ed25519 (`solana_signMessage`) for Solana (see "Solana
signatures" below):

```
wssh login v1
Sign only if you just ran wssh yourself
flow: server | client
server: <server name>
host: <SHA256 fingerprint of the server's ed25519 host key>
user: <login name>
ts: <UTC time, 2006-01-02T15:04:05Z>
nonce: <64 hex digits>
```

### Server flow (default)

`pam_wssh.so` asks `wallet-verify challenge` for a message with the server's
own data (its host key, its first `server_names` entry, `PAM_USER`, the current
time and a random 256-bit nonce) and sends it to the client as the
keyboard-interactive prompt. Before anything is signed, `wssh` checks that the
challenge is canonical, that `host` is the fingerprint `known_hosts` has for
this connection (otherwise the server may be relaying another server's login,
and wssh stops), that `user` is the login name, and that `ts` is within 10
minutes of the local clock. The wallet signs the bytes as they are.
`wallet-verify verify-challenge` then accepts only if:

1. the challenge is for this host key, one of the `server_names` and `PAM_USER`;
2. it is at most `challenge_ttl` seconds old (120 by default) by the server
   clock, and not from the future;
3. the signature over exactly these bytes is from the account in the
   response (Ethereum: low-s only, EIP-2; Solana: see below);
4. the account is in the user's allowlist (as in the client flow, item 4
   below);
5. the challenge was not answered before (replay cache).

The nonce comes from the server and the challenge lives only `challenge_ttl`
seconds, so a signature obtained in advance is useless.

### Client flow

`wallet-verify` on the server rebuilds this message from **its own** data (its
host key, its `server_names`, `PAM_USER`) plus `ts` and `nonce` from the token,
recovers the signer and accepts only if:

1. `server` is one of the server's `server_names`;
2. `ts` is within `max_skew` seconds of the server clock (120 by default);
3. the signature recovers to the account in the token (low-s only, EIP-2);
4. the account is listed in the user's `~/.ssh/authorized_addresses`, and that
   file and every directory up to the home are owned by the user or root and
   not writable by group or others (like sshd's `StrictModes`);
5. the message was not used before (replay cache in `/run/wssh/seen`, entries
   kept for 2 × max(`max_skew`, `challenge_ttl`)).

A signature is therefore bound to one server (host key and name), one login
name and one short time window, and can be used once.

Time zones play no role: all times are UTC Unix seconds on both sides.

### Solana signatures

A Solana account is an ed25519 public key in base58 (case matters); a
signature is 64 bytes in base58. wssh sends the message to the wallet as plain
text. Most wallets (Tangem among them) sign those bytes as they are; wallets
backed by hardware wrap them in a Solana off-chain message first. The token
does not say which, so `wallet-verify` accepts a signature over any envelope
that is fully determined by the message and the account, and logs which one
matched (`sig=`):

| `sig=` | Signed bytes |
|---|---|
| `raw` | the message |
| `offchain-v0` | `"\xffsolana offchain"`, version 0, format, u16 length, message (Anza SDK layout) |
| `offchain-v0-ledger` | `"\xffsolana offchain"`, version 0, 32-byte application domain **of zeros**, format, signers `[account]`, u16 length, message (the original proposal, Ledger's app) |
| `offchain-v1` | `"\xffsolana offchain"`, version 1, signers `[account]`, message (sRFC 38) |

Every envelope still contains the exact message, so the binding to host,
server, user, time and nonce is the same as for Ethereum. A Ledger-style v0
message with any other application domain is refused: the token has no room to
carry it.

Public keys of small order (including the all-zero "system program" key) are
refused everywhere: with such a key, `crypto/ed25519` accepts a forged
signature (R = identity, S = 0) for any message.

A signed login message is not a Solana transaction: it starts with
`wssh login v1`, which does not parse as a transaction header, and wallets that
check (Tangem) sign it as text.

### NEAR signatures

NEAR wallets sign NEP-413 messages: ed25519 over
`sha256(borsh(2^31 + 413) || borsh({message, nonce[32], recipient, callbackUrl: None}))`.
wssh signs the exact login message with `nonce` = the 32 bytes of the
message's `nonce` field and `recipient` = `wssh:<server>`, so the binding to
host, server, user, time and nonce is the same as for the other chains.
NEP-413 prefixes the payload with the tag `2^31 + 413` so that a signed
message cannot be taken for a transaction.

A NEAR account is a name (`alice.near`) with any number of keys, and which keys
it has is on-chain state. The server never asks the network: an allowlist line
names the account **and** one key, `near:alice.near ed25519:<base58>`, and the
token and response carry the key in their `extra` field. Login is allowed only
when that exact pair is listed and the key's signature verifies (logged as
`key=ed25519:…`, `sig=nep413`). Consequences:

- removing the key from the account on-chain does **not** revoke it for wssh;
  remove the allowlist line too;
- a key added to the account later is not accepted until it is listed;
- the server cannot tell whether the key is a full-access key; it only checks
  that the listed key signed. Small-order keys are refused like for Solana.

### The browser bridge

NEAR wallets and Solana browser extensions are reached through a page that
`wssh` serves itself (`--wallet browser`):

- it listens on `127.0.0.1` at a random port (or `bridge_port` from the
  config, so that wallets can remember the site), only for one signature, and the
  page lives under a random 256-bit path printed in the terminal; wssh stores
  nothing between runs (with a fixed port the browser keeps the site's local
  storage, such as NEAR Connect's last chosen wallet). A fixed port is known in
  advance, but the path is still secret, and if another program holds the
  port, wssh stops with an error instead of sharing it;
- it answers only requests with `Host: 127.0.0.1:<port>`, which a DNS
  rebinding attack cannot produce, and accepts the result only as a JSON POST
  with `Origin: http://127.0.0.1:<port>`, so another web page cannot post one
  (cross-origin JSON needs a CORS preflight, which wssh never grants);
- responses send `Referrer-Policy: no-referrer` (the path is the secret),
  `Cache-Control: no-store`, and a CSP with `frame-ancestors 'none'`;
- **the page's answer is not trusted**: wssh verifies the signature with the
  server's own code (and for NEAR checks that the reported key made it) before
  anything is sent to the server. A wrong or hostile page can at worst make the
  login fail.

What the page loads: wssh's own script and NEAR Connect
(`@hot-labs/near-connect` 0.12.0, MIT), embedded in the binary and pinned by
the npm tarball's SHA-512. NEAR Connect fetches its list of wallets from
`raw.githubusercontent.com/hot-dao/near-selector` (falling back to jsDelivr)
and runs each wallet's connector script in a sandboxed iframe. Those scripts
come from the web at signing time. A compromised connector could ask your
wallet for something else than wssh's message, a transaction for example; it
cannot log in by itself, because the signature is checked against the exact
login message, which in `--flow server` contains a fresh server nonce. Approve
only a message request whose text matches the page and the terminal. This is
the same trust every dApp that uses NEAR Connect places in it.

The script content policy does not restrict scripts or connections, because
NEAR Connect builds its iframes from the wallet manifest at run time. A
stricter policy could not be tested against real wallets for this stage.

## Threats

| Threat | `--flow client` | `--flow server` |
|---|---|---|
| Replay on another server | protected: `host` and `server` are signed | protected |
| Replay of the same signature | protected: replay cache and the `max_skew` window | protected: cache, `challenge_ttl`, random server nonce |
| Phishing: a malicious dApp asks you to sign a message for your server | **vulnerable** within `max_skew`: everything in the message is public or guessable | only a real-time relay: the attacker must open the SSH session and get you to sign its challenge within `challenge_ttl` |
| Server impersonation (MITM) | ssh checks the host key; wssh takes the fingerprint only from `known_hosts`, never from the network | the same, plus the client checks `host` in the challenge |
| Cloned servers sharing a host key | partly: `server_names` must also match | partly |
| Server compromise | no secrets on the server: only public addresses | the same |
| Lost wallet, WalletConnect outage, flat phone | emergency user (below) | the same |
| Another local user or web page talks to the browser bridge | the URL path is a 256-bit secret; Host and Origin are checked; the result is verified anyway | the same |
| Clock drift | client and server clocks must agree within `max_skew` | only the server clock matters |

**`--auth 2fa` closes phishing in both flows**: a signature is useless without
the user's SSH private key. This is why `2fa` is the default and why
`--auth wallet --flow client` needs `--force-weak`.

Not protected:

- a compromised client at the moment of signing (it can ask the wallet to sign
  anything it likes);
- trust on first use: the first `ssh` connection accepts the host key it is
  shown; distribute `known_hosts` instead (below);
- cloned servers whose `server_names` also coincide.

### Phishing in the client flow, in detail

In the client flow the client writes the message. An attacker who knows your
server name, its host key fingerprint (public: anyone can connect and see it)
and your login name can build a valid message with the current time and a nonce
of their choice, and ask you to sign it on a website that looks legitimate. If
you sign, they can log in within `max_skew` seconds, unless `--auth 2fa` also
demands your SSH key. The wallet shows the full text, including the line
"Sign only if you just ran wssh yourself": read it.

### The relay (WalletConnect)

WalletConnect messages pass through the public relay
(`wss://relay.walletconnect.org`), end-to-end encrypted (X25519, HKDF-SHA256,
ChaCha20-Poly1305). The relay sees which topics talk and when, not the content.
It cannot forge a login: the server checks the wallet's signature itself. The
relay can only block logins (use the emergency user then).

The session key is stored in `~/.config/wssh/session.json` with mode 0600; wssh
refuses to read it if group or others can. Whoever has this file can send sign
requests to your wallet, which you still have to approve on the device. Run
`wssh unpair` to end the session.

## Emergency access (break-glass)

`--auth 2fa` and `--auth wallet` lock out anyone whose wallet is not at hand.
install.sh therefore requires either `--breakglass-user NAME` or an explicit
`--no-breakglass`.

The emergency user must exist and have SSH keys in `~/.ssh/authorized_keys`.
install.sh appends to the **end** of `/etc/ssh/sshd_config`:

```
# BEGIN wssh breakglass
Match User NAME
    AuthenticationMethods publickey
# END wssh breakglass
```

(It must be at the end of the main file: a `Match` block applies until the end
of the file, while drop-ins in `sshd_config.d` are included at the top.)

Recommendations:

- Keep the emergency key apart from everyday keys: offline, or on a hardware
  key (FIDO2 `ed25519-sk`), ideally with a passphrase.
- Give the emergency user `sudo` only if you need it to recover, and watch its
  logins: `journalctl -u ssh | grep 'Accepted publickey for NAME'`. Alert on
  any.
- Test it after installing, before closing your current session.
- `--no-breakglass` is only reasonable when there is out-of-band access (a
  provider console, IPMI).

## Distributing `known_hosts`

wssh signs the host key fingerprint it finds in `known_hosts`; it never trusts
the key the server presents. Make sure that entry is right:

- Best: collect the fingerprint on the server
  (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`) through a trusted
  channel (provider console, configuration management) and add the public key
  to `~/.ssh/known_hosts` or a shared `GlobalKnownHostsFile`.
- With DNSSEC: publish SSHFP records (`ssh-keygen -r host`) and use
  `VerifyHostKeyDNS yes`.
- With many servers: an SSH host CA (`@cert-authority` in `known_hosts`) does
  not help wssh yet: wssh needs the server's plain ed25519 key entry.
- If you accept trust on first use, compare the fingerprint `ssh` shows the
  first time with the one on the server.

`wssh show-fingerprint user@host` prints exactly what will be signed.

## Server side

- `wallet-verify` runs as root under `pam_exec` or `pam_wssh.so`. It is pure Go
  (no cgo) and depends only on the Go standard library, `golang.org/x/crypto`
  and `decred/secp256k1`; CI enforces that list.
- `pam_wssh.so` (Rust, the only code loaded into sshd) holds no crypto and no
  parsing: it runs `wallet-verify challenge`, shows the prompt and passes the
  answer to `wallet-verify verify-challenge`. The verifier gets a cleared
  environment (`PATH`, `PAM_USER`, `PAM_RHOST` only), 3 seconds and at most 400
  bytes of output; answers over 512 bytes or with control characters are
  refused before the verifier runs; any error, panic or unknown module argument
  denies. Its only dependency is `pam-bindings` (MIT). It is built against
  glibc 2.35, so it loads on Ubuntu 22.04+ and Debian 12+.
- `/etc/wssh/wssh.conf` and its directory must be owned by root and not
  writable by group or others, or every login is refused.
- The PAM line (before `@include common-auth` in `/etc/pam.d/sshd`), server
  flow:
  `auth [success=done default=die] pam_wssh.so verifier=/usr/local/sbin/wallet-verify config=/etc/wssh/wssh.conf`;
  client flow:
  `auth [success=done ignore=ignore default=die] pam_exec.so expose_authtok quiet /usr/local/sbin/wallet-verify verify`.
  `default=die` stops the stack on any failure, so the wallet check can never
  fall through to a password. `ignore=ignore` is needed for `pam_setcred`,
  where `pam_exec` returns `PAM_IGNORE`; during authentication `pam_exec`
  without `type=` returns only success or an error. `pam_wssh` answers
  `pam_setcred` with success itself.
- install.sh sets `PasswordAuthentication no`. Denials are logged with the
  reason (`journalctl -t wallet-verify -t pam_wssh`, facility `authpriv`).
- install.sh downloads binaries only from the release of its own version and
  checks them against SHA-256 sums embedded in the script, which you fetch over
  HTTPS. It is safe to pipe into bash: everything is inside functions and the
  last line calls `main`, so a cut download runs nothing.

## Reporting issues

Please report security issues privately through GitHub security advisories of
this repository.
