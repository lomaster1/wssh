# Stage 0 research: WalletConnect (SPEC 6.6)

> **Decision (2026-12-13): option B — our own minimal dApp side of WalletConnect v2,
> MIT.** The SDK is not used. SPEC 6.6 is updated accordingly.

Date: 2026-12-13. Candidate library: `github.com/WalletConnect/walletconnect-go` v1.0.0
(the only tag; last push 2026-12-08). Requires Go 1.26+.

## Summary

| Question | Answer |
|---|---|
| Does the dApp-side API fit? | Yes: `New` → `Connect` → `conn.Wait` → `Request`, exactly as SPEC 6.6 assumes. |
| Can it save and restore a session? | **Yes.** All state goes through the `storage.KV` interface. `storage.OpenBolt(path)` keeps it in a bbolt file; a client restarted on the same storage keeps its identity and sessions and receives messages sent while it was down. We can also implement `storage.KV` ourselves (4 methods) over `~/.config/wssh/session.json` to keep the file name from SPEC 6.2. |
| Non-EVM namespaces (`solana`, `near`)? | Yes, generically. Namespaces are validated only as CAIP-2/CAIP-10 strings (`internal/namespaces`); nothing is EVM-specific on the dApp side. `solana_signMessage` and `near_signMessage` are plain session requests. |
| **Is the license acceptable?** | **Needs your decision.** It is not an open-source license; see below. |

Because of the license, I stopped here as SPEC 6.6 requires. The decision is option B;
`client/internal/wc` is a stub until stage 1a.

## The license: "WalletConnect Community License Agreement" (Reown, Inc., 2025-08-20)

GitHub reports it as `NOASSERTION`. It is a proprietary source-available license.
That is why pkg.go.dev hides the documentation. These clauses matter for an MIT project
that ships binaries (summary only, not legal advice):

| Clause | What it says | Impact on wssh |
|---|---|---|
| 1a | Perpetual, non-exclusive, **non-sublicensable**, non-transferable license to use, copy, distribute, modify. | We may ship `wssh` binaries that include the SDK. |
| 1b, 3 | Royalty-free for non-commercial use and for "development of your applications". A **commercial license is required above 500 MAU or 2.5M RPC calls per month**. MAU means unique wallet accounts connecting to "your app". | A popular open-source CLI could cross 500 MAU. It is unclear whether this is counted per project ID (each wssh user brings their own Reown project ID, SPEC 6.2) or per distributed app. |
| 1c | Rights in any **modification of the SDK are assigned to Reown**, and modified sources must be sent to them. | Only applies if we patch or fork the SDK. Using it unmodified is fine. |
| 2a | Anyone distributing a product that uses the SDK must include the notice "Portions © 2025 Reown, Inc. All Rights Reserved" and **a copy of the license**. | Easy: add a NOTICE file and the license text to releases. |
| 2b | All use **must connect to Reown's network** (relay) unless they approve otherwise. | No change for us, since we use their relay anyway. It does rule out self-hosted relays. |
| 7 | "Confidentiality": the SDK is said to contain non-public confidential information that must not be disclosed. | Contradicts the code being public on GitHub. It is unclear in practice, but it is a legal risk. |
| 8a, 11a | Future license versions apply to future releases, and Reown may **amend the license unilaterally**. | Long-term dependency risk: terms may get worse on upgrade, for example for a security fix. |
| 10 | Binding arbitration in Delaware, no class actions. | Usual for proprietary licenses. |

Other behaviour to configure if we use the SDK:

- **Telemetry:** like the JS SDK, it reports every API call to `pulse.walletconnect.org`
  (without payloads, keys or addresses) when `Metadata.URL` is set. Turn it off with
  `Options.NoTelemetry`.
- **Trace file:** with bbolt storage it writes `<db>.trace.jsonl` next to the database by
  default. Turn it off with `Options.NoTraceFile`, or use our own `storage.KV`.
- **Total network value:** relay publishes carry metadata (chain, method, correlation id)
  next to the encrypted payload. This cannot be turned off. It does not include message
  contents.
- **Dependencies:** OpenTelemetry (several modules), bbolt, `coder/websocket`, `mr-tron/base58`,
  `x/crypto`. These affect the client only. SPEC 11 keeps them out of the server.

## Options

**A. Use the SDK under its license (fastest).**
Wrap it behind a small interface in `client/internal/wc` (`Pair`, `Accounts`, `PersonalSign`,
`Unpair`) so it can be replaced later. Ship NOTICE plus the license text with releases.
Set `NoTelemetry`. Store the session through our own `storage.KV` in `session.json` (0600).
- Pros: interop-tested against the official JS SDK, golden vectors, maintained by Reown.
  Stage 1a can start right away.
- Cons: proprietary terms (MAU threshold, confidentiality, unilateral amendment). The
  release artifacts are no longer "pure MIT".

**B. Our own minimal dApp side of WalletConnect v2 (as listed in SPEC 6.6).**
Relay over WebSocket (`irn_subscribe`, `irn_publish`, subscription acks), relay auth JWT
(ed25519 `did:key`), X25519 + HKDF-SHA256 + ChaCha20-Poly1305 envelopes (type 0 and 1),
pairing URI → `wc_sessionPropose` → `wc_sessionSettle` → `wc_sessionRequest`, plus expiry,
`wc_sessionDelete`, ping and persistence. Estimate: 1500–2500 lines of Go plus tests,
using only `x/crypto` and a WebSocket library (`coder/websocket`, ISC).
- Reference: `github.com/tranvictor/jarvis/walletconnect` is **MIT** and active
  (`relay`, `wccrypto`, `caip`, `payload` packages). Its code can be adapted with
  attribution. Importing the jarvis module directly would pull its large dependency tree,
  so it is not recommended.
- Pros: pure MIT. No telemetry, no MAU terms. Only the parts we need.
- Cons: about 1–2 extra weeks before stage 1a. Security-sensitive crypto and protocol code
  that we must test ourselves: we can use the SDK's published vectors and run interop tests
  against the official JS SDK. Using Reown's relay still requires a project ID and their
  Terms of Service. That applies to every option.

**C. Hybrid: A now, B later.** Start stage 1a on the SDK behind the interface. Write B
afterwards and switch before the first public release.

My recommendation: **B** if the release must be purely MIT, otherwise **C**. In either case
`client/internal/wc` exposes the same narrow interface, so the rest of the client does not
depend on the choice.

## Stage 1a: the implementation

Option B was chosen (see the decision above). `client/internal/wc` implements the
dApp side only, about 1,100 lines with comments:

| File | What |
|---|---|
| `crypto.go` | envelopes type 0/1 (ChaCha20-Poly1305), X25519, HKDF-SHA256, topic = sha256(symKey) |
| `auth.go` | relay JWT (EdDSA, `did:key` issuer), pairing URI |
| `relay.go` | WebSocket JSON-RPC: `irn_subscribe`, `irn_publish`, acks of `irn_subscription`, pings |
| `session.go` | `wc_sessionPropose` → response → `wc_sessionSettle` → `wc_sessionRequest`; answers `wc_sessionPing/Update/Extend/Event/Delete` |
| `store.go` | `~/.config/wssh/session.json` (0600, atomic write, no symlinks), QR code |

The envelope, key derivation and relay-auth code is adapted from
`tranvictor/jarvis/walletconnect` (MIT; notice in `client/internal/wc/LICENSE-jarvis`).
The standard library covers X25519 (`crypto/ecdh`), HKDF (`crypto/hkdf`) and Ed25519;
ChaCha20-Poly1305 comes from `golang.org/x/crypto`, already a dependency.

New client dependencies (the server and `shared` are unaffected):

| Module | License | Why |
|---|---|---|
| `github.com/coder/websocket` v1.8.14 | ISC | The standard library has no WebSocket client. No dependencies of its own; concurrent writes and ping/pong built in. `golang.org/x/net/websocket` lacks ping and close handling. |
| `github.com/mdp/qrterminal/v3` v3.2.1 | MIT | QR code in the terminal, named in SPEC 6.6. Pulls `rsc.io/qr` (BSD-3-Clause) and `golang.org/x/term`. |

Tests:

- `wc_test.go` runs the full flow against an in-memory relay (`fake_test.go`) that
  checks the JWT signature and payload ids, and a fake wallet that pairs, approves,
  signs with a test key, declines, or ends the session.
- `testdata/vectors.json` (when generated) pins the crypto, the URI and the JWT to the
  official JS packages (`@walletconnect/utils` 2.21.0, Apache-2.0;
  `@walletconnect/relay-auth` 1.1.0, MIT): `testdata/gen/gen.mjs`. They are used at
  development time only and are not shipped.
- Not automated: interop with real wallets over the public relay. It needs a Reown
  project ID; the manual steps are in the stage 1a PR.

## Sources

- License text: `LICENSE.md` in the repository (fetched 2026-12-13).
- README sections "Storage", "Telemetry", "Total network value", "Scope"; `storage/storage.go`
  (KV interface); `storage/bolt.go` (file mode 0600); `internal/namespaces` (CAIP checks only).
- jarvis: `github.com/tranvictor/jarvis`, license MIT (GitHub API), packages under `walletconnect/`.
