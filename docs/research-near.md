# Research: NEAR message signing and the browser bridge (stage 3)

Sources read on 2026-12-13, and what wssh does with them.

## NEP-413 (`signMessage`)

Source: <https://github.com/near/NEPs/blob/master/neps/nep-0413.md> and the
reference implementation it links (`wallet.ts` in the NEP's examples).

- Payload, Borsh-serialized: `message: string`, `nonce: [u8; 32]`,
  `recipient: string`, `callbackUrl: Option<string>`.
- The serialization is prefixed with the tag `2^31 + 413` as a Borsh u32
  (little-endian bytes `9d 01 00 80`), hashed with SHA-256, and the 32-byte
  hash is signed with ed25519.
- Wallets return `{accountId, publicKey: "ed25519:<base58>", signature: <base64>}`.

wssh: `message` = the canonical login message (SPEC 3.1), `nonce` = the 32
bytes of its `nonce` field, `recipient` = `wssh:<server>` (the `server` field),
`callbackUrl` = None (`00`). The layout is unit-tested byte by byte
(`shared/chains/near`, `TestPayloadLayout`).

**Real wallet vector.** NEAR's backend authentication guide
(<https://docs.near.org/web3-apps/backend/>, the `verify-signature` example of
near-api-examples) publishes a signature made by a wallet: message
`"log me in"`, recipient `"http://localhost:3000"`, nonce bytes `0..31`, key
`ed25519:AtH7GEjv2qmBVoT8qoRhWXizXM5CC12DC6tiqY9iNoRm`, signature
`IfModLa3g3czlyPhkg/LSkTFSy7XCGreStZJTDIO1m3viEnYFLdXfpz1gYUVKYv3W2vwcV77TmGEzc9y0Nz+AA==`.
`shared/chains/near` verifies it (`TestWalletVector`), which confirms the tag,
the field order and the absence of a length prefix on the nonce.

## Account IDs and keys

Account IDs follow nearcore's rule: 2 to 64 characters, matching
`^(([a-z\d]+[-_])*[a-z\d]+\.)*([a-z\d]+[-_])*[a-z\d]+$` (named accounts such
as `alice.near`, implicit accounts of 64 hex digits). An account has any number
of access keys, stored on chain. NEP-413 proves possession of a key, not that
the key belongs to the account; dApps check that with an RPC call
(`view_access_key`). The wssh server makes no network calls, so the
allowlist pins the key: `near:<account> ed25519:<base58>` (SPEC 10, stage 3).
The token and the server-flow response carry the key in `extra` as bare base58,
because `:` separates token fields.

## NEAR Connect (`@hot-labs/near-connect`)

Sources: <https://docs.near.org/tools/near-connect>; the npm package
`@hot-labs/near-connect@0.12.0` (tarball read directly; `package.json`,
`build/*.d.ts`, `build/*.js`).

- License MIT (HOT Labs). No runtime dependencies. The npm tarball's
  `dist.integrity` is
  `sha512-aBb1UPGr43tHPsj/uk3fEwCn83Y7+cO6Ct8B6G/dm9EkTwXh9/xntXyWhQ6fA1eSt2WtYqSczOCENXlrBAXZqg==`.
- `build/` is CommonJS (TypeScript output) with only relative `require`s and no
  Node built-ins, so it can be bundled without a JavaScript toolchain. wssh's
  generator (`client/internal/bridge/gen`, Go stdlib only) checks the integrity,
  wraps each module in a function and writes one script that defines
  `window.NearConnect`. Source maps are dropped.
- API used: `new NearConnector({network: "mainnet", features: {signMessage: true}, footerBranding: null})`,
  `connector.connect()` (shows the wallet picker, signs in without adding a key,
  returns the wallet), `wallet.signMessage({message, recipient, nonce: Uint8Array, signerId?})`
  → `{accountId, publicKey, signature}`.
- The wallet list is a manifest fetched at run time from
  `raw.githubusercontent.com/hot-dao/near-selector/refs/heads/main/repository/manifest.json`
  (jsDelivr mirror as fallback). Each wallet's connector ("executor") script
  is loaded from the URL in the manifest and runs in a sandboxed `srcdoc`
  iframe. The option `cspNonce` exists for pages with a strict CSP; wssh's page
  sets no script CSP (see SECURITY.md).
- `connect({signMessageParams})` (sign-in and sign in one step) exists too, but
  only for wallets with the `signInAndSignMessage` feature; wssh uses
  `connect()` then `signMessage()`, which every wallet with `signMessage`
  supports, at the cost of two approvals in some wallets.

## Wallet Standard (Solana browser extensions)

Source: <https://github.com/wallet-standard/wallet-standard> (`@wallet-standard/base`,
`@wallet-standard/app`) and `@solana/wallet-standard-features`.

Without the npm packages, the protocol is two window events: the app listens
for `wallet-standard:register-wallet` and calls `event.detail({register})`, and
dispatches `wallet-standard:app-ready` with `detail = {register}` for wallets
that loaded first. A wallet object has `name`, `icon` (data URI), `chains`
(`solana:mainnet`, …) and `features`:

- `standard:connect` → `connect()` → `{accounts}`, each with `address`
  (base58) and `publicKey`;
- `solana:signMessage` → `signMessage({account, message: Uint8Array})` → an
  array of `{signedMessage, signature, signatureType?}`. `signedMessage` may
  differ from the input (a wallet may wrap it). wssh ignores it and verifies
  the signature against all envelopes it accepts (research-solana.md).

## Identify mode (pair / install-cmd with `--wallet browser`)

The install command for NEAR needs the key the wallet signs with. NEAR
Connect's `getAccounts()` may return a `publicKey`, but it is optional and need
not be the key `signMessage` uses. wssh therefore has the wallet sign a short
NEP-413 message:

```
wssh identify v1
This signature only shows wssh your account and key. It logs in nowhere.
nonce: <64 hex>
```

with recipient `wssh-identify`, and verifies it before printing the key. It is
not a login message (other header, no `wssh:` recipient), so it cannot be used
to log in anywhere. Solana extensions identify by `connect()` alone.

## Not covered

- Tangem has no NEAR in its WalletConnect (SPEC 10). NEAR over WalletConnect
  (`near_signMessage`) is not implemented: the browser bridge covers NEAR.
- No real wallet could be driven from CI. The page is tested with Go tests
  that play the browser (`client/internal/bridge`, `client/cmd/wssh`); real
  wallets need the manual steps in the PR.
