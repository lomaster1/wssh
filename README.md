# wssh: SSH login confirmed by a crypto wallet signature

> **Status: stage 3.** Ethereum, Solana and NEAR wallets, both signature flows:
> `--flow server` (default: `pam_wssh.so`, random challenge) and
> `--flow client`. The specification is in [SPEC.md](SPEC.md) (in Russian).

`wssh deploy@server` sends a signature request to your wallet: MetaMask, Tangem or
any other WalletConnect wallet, with an Ethereum (`personal_sign`) or Solana
(`solana_signMessage`) account. You confirm it on the phone and are logged in.
NEAR wallets and Solana browser extensions sign in a browser tab that wssh
opens on `127.0.0.1` (`--wallet browser`, NEP-413 for NEAR). The
server needs no SSH CA and no external service: like `authorized_keys`, but with
wallet addresses in `~/.ssh/authorized_addresses`.

## Modes

Two independent settings, both chosen at install time.

**Login scheme** (`--auth`, sshd `AuthenticationMethods`):

| `--auth` | sshd | Meaning |
|---|---|---|
| `2fa` (default) | `publickey,keyboard-interactive` | SSH key **and** wallet |
| `wallet` | `keyboard-interactive` | wallet only |
| `either` | `publickey keyboard-interactive` | SSH key **or** wallet |

**Signature flow** (`--flow`, who writes the signed message):

| `--flow` | Who writes it | Server side | Phishing resistance |
|---|---|---|---|
| `server` (default) | the server, random challenge | `pam_wssh.so` (small Rust module) + `wallet-verify` | strong: only a real-time relay works |
| `client` | the client | `pam_exec` + `wallet-verify` (Go only) | weak: the message is predictable, a malicious site can ask you to sign it in advance |

**Recommendation:** `--auth 2fa --flow server` (the defaults). `2fa` closes
phishing in both flows: a signature is useless without your SSH key. Use
`--flow client` only where no PAM module may be installed.
`--auth wallet --flow client` is refused unless you pass `--force-weak`. See
[docs/SECURITY.md](docs/SECURITY.md).

## Quick start

### 1. Client

Download `wssh` for your platform (Linux or macOS, amd64 or arm64) from the
[releases](https://github.com/lomaster1/wssh/releases) and put it in your `PATH`.
WalletConnect needs a free project ID from <https://cloud.reown.com>:

```
mkdir -p ~/.config/wssh
cat > ~/.config/wssh/config.toml <<'EOF'
project_id = "your-reown-project-id"
EOF
```

Connect the wallet. `wssh pair` prints a QR code; scan it with the wallet app:

```
wssh pair
```

It then prints the command that installs wssh on a server and allows this
wallet, for example:

```
curl -fsSL https://github.com/lomaster1/wssh/releases/download/v0.1.0/install.sh | sudo bash -s -- \
  --auth 2fa --breakglass-user CHANGE_ME \
  --user deploy --address eip155:0x9b2055d370f73ec7d8a03e965129118dc8f5bf83
```

Other options: `wssh install-cmd --help` (another login, scheme, several
accounts, download-and-inspect variant).

**NEAR, or a Solana browser extension (Phantom, Solflare…):** no project ID is
needed. Run `wssh --wallet browser pair`: wssh opens a page on `127.0.0.1`, you
pick the wallet there, and it prints the install command. A NEAR wallet signs a
short "wssh identify" message so that wssh learns the key it signs with; the
allowlist names the account **and** that key, because the server never asks the
NEAR network which keys an account has:

```
  --user deploy --address 'near:alice.near ed25519:GyGKxMyg1p9SsHfm15MkNUu1u9TN2JtTspcdmrtGUdse'
```

Put `wallet = "browser"` into the config (or `default_account = "near:…"`, which
implies it) to use the browser for every login.

### 2. Server (Debian 12+, Ubuntu 22.04+)

1. Pick an **emergency user**: an existing account that logs in with an SSH key
   only. It keeps working when the wallet is unavailable. Replace `CHANGE_ME`
   with it; install.sh refuses to run with the placeholder.
2. Run the command as a user with `sudo`. It shows what it will change and asks
   for confirmation (through `/dev/tty`, or pass `--yes`).
3. **Keep the current session open** and check in a new terminal:
   `wssh deploy@server`, and `ssh <emergency user>@server`.

The server needs the host's ed25519 key in your `known_hosts`. Make one plain
`ssh` connection first, or better, distribute `known_hosts` in advance
([docs/SECURITY.md](docs/SECURITY.md)).

### 3. Log in

```
wssh deploy@server                 # any ssh arguments work: -p, -i, -J, commands…
wssh --account eip155:0x… deploy@server
wssh show-fingerprint deploy@server  # what will be signed
```

`wssh` runs your system `ssh`. When sshd asks for the wallet check, `wssh`
checks the server's challenge (its host key against `known_hosts`, the login
name, the time), sends a signature request to the wallet, checks the
signature locally and answers. The wallet shows a readable message:

```
wssh login v1
Sign only if you just ran wssh yourself
flow: server
server: server.example.com
host: SHA256:…
user: deploy
ts: 2026-12-13T10:00:00Z
nonce: …
```

### More

```
wssh accounts                      # accounts of the wallet session
wssh unpair                        # end the WalletConnect session
install.sh --add-address deploy eip155:0x…   # allow one more wallet (no sshd changes)
install.sh --add-address deploy solana:7S3P…  # Solana: the base58 public key, case as is
install.sh --add-address deploy 'near:alice.near ed25519:Gy…'  # NEAR: account and key, one argument
install.sh --uninstall                       # remove (allowlists are kept)
```

Client config `~/.config/wssh/config.toml`:

| Key | Meaning |
|---|---|
| `project_id` | Reown/WalletConnect project ID (or `WSSH_PROJECT_ID`) |
| `default_account` | account to sign with when the wallet has several |
| `release_base_url` | where `install-cmd` points (mirrors, tests) |
| `wallet` | `walletconnect` or `browser` (default: `browser` for a `near:` account, else `walletconnect`); `--wallet` overrides |
| `bridge_port` | fixed `127.0.0.1` port of the browser page, e.g. `bridge_port = 8765` (1024–65535). Unset: a random port each time, and wallets that remember sites per origin (Phantom) ask to connect again on every login |

The session is kept in `~/.config/wssh/session.json` (mode 0600) and reused; a
new QR code is needed only when it expires or the wallet disconnects. The
browser bridge keeps no session: every signature opens a new tab, and the
account is chosen in the wallet (or fixed with `--account`).

Server config `/etc/wssh/wssh.conf` is written by install.sh. Denials are
logged with the reason to `authpriv`: `journalctl -t wallet-verify -t pam_wssh`.

## Repository layout

| Path | What |
|---|---|
| `shared/` | Go module shared by client and server: wire formats (`proto`), signature checks (`chains/evm`, `chains/solana`, `chains/near`), account IDs (`account`), test vectors |
| `server/` | `wallet-verify` (Go), `pam_wssh.so` (Rust, `server/pam`), `install.sh` (`server/deploy`) |
| `client/` | `wssh` (Go), including a minimal WalletConnect v2 implementation (`client/internal/wc`) and the browser bridge (`client/internal/bridge`) |
| `test/integration/` | End-to-end tests in Docker: Debian 12 sshd set up by install.sh, wssh with a test signer |
| `test/pam-proto/` | Stage 0 PAM prototype checked against real sshd |
| `docs/` | [Security](docs/SECURITY.md), research: [WalletConnect](docs/research-walletconnect.md), [PAM in Rust](docs/research-pamsm.md), [Solana signing](docs/research-solana.md), [NEAR signing and the browser bridge](docs/research-near.md) |

## Development

Requirements: Go 1.26+, Rust stable, `libpam0g-dev`, `shellcheck`, `staticcheck`;
Docker for `make integration` and `make pam-proto`.

```
make test          # Go and Rust unit tests
make lint          # gofmt, go vet, staticcheck, dependency allowlist, shellcheck, rustfmt, clippy
make integration   # Docker: install.sh, sshd, wssh with the test signer (devsigner)
make dist          # release artifacts in dist/
```

The WalletConnect code can be checked against the public relay (pairing,
signing and reconnecting with a fake wallet; needs a Reown project ID):
`cd client && WSSH_LIVE_PROJECT_ID=<id> go test -run TestLiveRelay -v ./internal/wc`.

The test signer (`client/internal/devsigner`) is compiled only with the
`devsigner` build tag; `make dist` refuses release binaries that contain it.

The browser page embeds NEAR Connect (`@hot-labs/near-connect` 0.12.0, MIT),
bundled from the npm tarball by a stdlib-only generator that checks the
tarball's pinned SHA-512 (no Node toolchain): `go run ./client/internal/bridge/gen`
rewrites `client/internal/bridge/assets/near-connect.js`; CI regenerates it and
fails on any difference.

Test vectors:
- `shared/proto/testdata/vectors.json`, from a public test key:
  `cd shared && go test ./chains/evm -run TestVectors -update`;
- `client/internal/wc/testdata/vectors.json`, from the official WalletConnect JS
  packages (dev-time only): `cd client/internal/wc/testdata/gen && npm ci --ignore-scripts && node gen.mjs`.

## License

MIT, see [LICENSE](LICENSE). Dependencies are under MIT-compatible licenses: the PAM
module uses `pam-bindings` (MIT); the client uses `coder/websocket` (ISC),
`mdp/qrterminal` (MIT) and `rsc.io/qr` (BSD-3-Clause); the browser page embeds
NEAR Connect (`@hot-labs/near-connect`, MIT, HOT Labs). The WalletConnect code in
`client/internal/wc` is adapted in part from `tranvictor/jarvis` (MIT, see
`client/internal/wc/LICENSE-jarvis`).
