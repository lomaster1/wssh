# Research: Solana message signing (stage 2)

Sources read on 2026-12-13, and what wssh does with them.

## WalletConnect `solana_signMessage`

Source: <https://docs.walletconnect.com/wallets/chains/solana> (same section in
the Reown RPC reference).

- Request params: `{"message": <base58 of the message bytes>, "pubkey": <base58 public key>}`.
- Response: `{"signature": <string>}`. The docs do not state the encoding; the
  example is base58. wssh accepts base58 and, leniently, hex or base64 of 64
  bytes, then checks the signature locally before sending it.
- Chain IDs are not in these docs. wssh proposes `solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`
  (mainnet, the first 32 characters of the genesis hash, per
  <https://namespaces.chainagnostic.org/solana/caip2>) as an optional namespace
  next to `eip155:1`, and accepts Solana accounts of any chain the wallet
  returns (the signature does not depend on the chain). The legacy id
  `solana:4sGjMW1sUnHzSxGspuhpqLDx6wiyjNtZ` that some wallets used is not
  proposed: no source we read mentions it.

## Tangem

Source: <https://github.com/tangem/tangem-app-ios/pull/244> (description only;
the PR is closed, merge status not shown).

Tangem's `solana_signMessage` signs the base58-decoded bytes as they are, with
no prefix. The PR adds a refusal when the bytes parse as a transaction
message. A wssh login message starts with `wssh login v1`; as a legacy
transaction header that would claim 119 signers and 104 accounts, far more
than the message length, so it does not parse as one.

## Off-chain message v0: two layouts

1. **Anza SDK** (`solana-sdk/offchain-message/src/lib.rs`, the implementation
   of `solana sign-offchain-message`):
   `"\xffsolana offchain" | version 0 | format (1) | length u16 LE | message`.
   Formats: 0 restricted ASCII (0x20..0x7e, body <= 1212), 1 limited UTF-8
   (body <= 1212), 2 extended UTF-8 (body <= 65515). The signature is ed25519
   over the whole serialization. Its test vectors (serialized bytes and SHA-256
   for "Test Message" and a Cyrillic text) are reproduced in
   `shared/chains/solana/solana_test.go`.
2. **Original proposal** (`docs/src/proposals/off-chain-message-signing.md` in
   solana-labs/solana) and **Ledger's app-solana**
   (`libsol/include/sol/offchain_message_signing.h`, `libsol/parser.c`):
   `"\xffsolana offchain" | version 0 | application domain (32) | format (1) |
   signer count (1) | signers (32 each) | length u16 LE | message`.
   Ledger dispatches only on the version byte and has no branch for the Anza
   layout. It requires its own key among the signers and format <= 1.

## Off-chain message v1 (sRFC 38)

Sources: <https://github.com/solana-foundation/SRFCs/discussions/3> and
Ledger's parser above, which implements it:
`"\xffsolana offchain" | version 1 | signer count (1) | signers (sorted,
unique) | message`. No application domain, no format, no length: the message
is the rest of the buffer, UTF-8.

## What wssh verifies

`shared/chains/solana.Verify` tries every envelope that is fully determined by
the message and the account: raw; v0 Anza with each format the message
satisfies; v0 Ledger with a zero application domain and signers `[account]`;
v1 with signers `[account]`. The login message contains newlines, so format 0
never applies to it.

Open point: a wallet that puts a non-zero application domain into a v0
Ledger-layout message cannot be verified, because the token (SPEC 3.2) has no
field for it. The `extra` field is reserved for NEAR. If such a wallet turns
up, the domain could be carried in `extra` for `solana`; that needs a SPEC
change.

## Small-order public keys

`crypto/ed25519.Verify` is cofactorless and accepts any public key that
decodes to a point. With the identity point as public key, R = identity and
S = 0 verify for every message (a unit test shows this). Solana's
`verify_strict` rejects small-order keys; wssh does the same in
`ParsePublicKey`, with a small `math/big` implementation of point decoding and
addition (the server's dependency allowlist has no curve library that exposes
this). The 8 torsion points are derived in the tests and all rejected.
