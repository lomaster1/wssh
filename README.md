# wssh: SSH login confirmed by a crypto wallet signature

> **Status: stage 0 (skeleton and research).** Nothing here logs anyone in yet.
> The specification is in [SPEC.md](SPEC.md) (in Russian).

`wssh deploy@server` sends a signature request to your wallet: a Tangem card, or
MetaMask and similar over WalletConnect. Once you sign, you are logged in. The server
needs no SSH CA and no external service: like `authorized_keys`, but with wallet
addresses in `~/.ssh/authorized_addresses`.

## Modes

| `--auth` | sshd `AuthenticationMethods` | Meaning |
|---|---|---|
| `2fa` | `publickey,keyboard-interactive` | SSH key **and** wallet |
| `wallet` | `keyboard-interactive` | wallet only |
| `either` | `publickey keyboard-interactive` | SSH key **or** wallet |

| `--flow` | Who writes the signed message | Phishing resistance |
|---|---|---|
| `client` | the client | weak: the message can be prepared in advance |
| `server` | the server (random challenge) | strong: only a real-time relay works |

Recommended default (from stage 1b): `--auth 2fa --flow server`.

## Repository layout

| Path | What |
|---|---|
| `shared/` | Go module shared by client and server: wire formats (`proto`), EVM signature check (`chains/evm`), account IDs (`account`), test vectors |
| `server/` | `wallet-verify` (Go), `pam_wssh.so` (Rust, `server/pam`), `install.sh` (`server/deploy`) |
| `client/` | `wssh` (Go) |
| `test/pam-proto/` | Stage 0 PAM prototype checked against real sshd |
| `docs/` | Research reports: [WalletConnect](docs/research-walletconnect.md), [PAM in Rust](docs/research-pamsm.md) |

## Development

Requirements: Go 1.26+, Rust stable, `libpam0g-dev`, `shellcheck`, `staticcheck`, `jq`;
Docker for `make pam-proto`.

```
make test     # Go and Rust unit tests
make lint     # gofmt, go vet, staticcheck, dependency allowlist, shellcheck, rustfmt, clippy
make dist     # release artifacts in dist/
```

Test vectors in `shared/proto/testdata/vectors.json` are generated with a public test key:
`cd shared && go test ./chains/evm -run TestVectors -update`.

## License

MIT, see [LICENSE](LICENSE). All dependencies are under MIT-compatible licenses: the PAM
module uses `pam-bindings` (MIT) and WalletConnect is implemented in this repository.
