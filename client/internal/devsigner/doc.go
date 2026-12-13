// Package devsigner is a test-only signer used by the integration tests in
// place of a real wallet. Its implementation is compiled only with the
// devsigner build tag and must never be part of a release binary; `make dist`
// checks the build settings of every release wssh binary.
//
// Environment (devsigner builds only):
//
//	WSSH_DEVSIGNER_KEY         hex secp256k1 private key (default: Hardhat account #0)
//	WSSH_DEVSIGNER_TS_OFFSET   seconds added to the message timestamp
//	WSSH_DEVSIGNER_HOST        host fingerprint to sign instead of the real one
//	WSSH_DEVSIGNER_SERVER      server name to sign instead of the real one
//	WSSH_DEVSIGNER_USER        user to sign instead of the real one
//	WSSH_DEVSIGNER_TOKEN       send this exact token instead of a signed one
//	WSSH_DEVSIGNER_RECORD      write the token sent to this file
//	WSSH_DEVSIGNER_REPLAY      send the token stored in this file
package devsigner
