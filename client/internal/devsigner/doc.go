// Package devsigner is a test-only signer used by the integration tests in
// place of a real wallet. Its implementation is compiled only with the
// devsigner build tag and must never be part of a release binary; `make dist`
// checks the build settings of every release wssh binary.
//
// Environment (devsigner builds only):
//
//	WSSH_DEVSIGNER_CHAIN       eip155 (default), solana or near
//	WSSH_DEVSIGNER_KEY         hex secp256k1 private key (default: Hardhat account #0),
//	                           or for solana and near a hex ed25519 seed (default: 32
//	                           bytes of 0x01 for solana, 0x03 for near)
//	WSSH_DEVSIGNER_SOLANA_FORMAT  envelope a Solana wallet signs: raw (default),
//	                           offchain-v0, offchain-v0-ledger, offchain-v1
//	WSSH_DEVSIGNER_NEAR_ACCOUNT  NEAR account ID (default wssh-test.near)
//	WSSH_DEVSIGNER_NEAR_KEY    hex ed25519 seed of a key to report instead of the
//	                           signing key (a lying wallet)
//	WSSH_DEVSIGNER_TS_OFFSET   seconds added to the message timestamp
//	WSSH_DEVSIGNER_HOST        host fingerprint to sign instead of the real one
//	WSSH_DEVSIGNER_SERVER      server name to sign instead of the real one
//	WSSH_DEVSIGNER_USER        user to sign instead of the real one
//	WSSH_DEVSIGNER_TOKEN       send this exact token instead of a signed one
//	WSSH_DEVSIGNER_RECORD      write the token sent to this file
//	WSSH_DEVSIGNER_REPLAY      send the token stored in this file
//	WSSH_DEVSIGNER_DELAY       wait this long (Go duration) before signing a challenge
//
// The tokens and overrides apply to server-flow responses too. Devsigner
// builds also have `wssh devsigner-sign`: it signs the message on stdin and
// prints a server-flow response.
package devsigner
