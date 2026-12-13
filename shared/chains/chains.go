// Package chains verifies a login signature for any supported namespace.
// Server and client call the same function, so the client checks a wallet's
// signature exactly as the server will.
package chains

import (
	"github.com/lomaster1/wssh/shared/account"
	"github.com/lomaster1/wssh/shared/chains/evm"
	"github.com/lomaster1/wssh/shared/chains/solana"
)

// Verify checks sig over msg by id and returns how it was signed:
// "personal_sign" for EVM, the envelope name for Solana.
func Verify(id account.ID, msg []byte, sig string) (string, error) {
	switch id.Namespace {
	case account.NamespaceEIP155:
		if err := evm.Verify(msg, sig, id.Account); err != nil {
			return "", err
		}
		return "personal_sign", nil
	case account.NamespaceSolana:
		f, err := solana.Verify(msg, sig, id.Account)
		return string(f), err
	default:
		return "", account.ErrUnsupportedNamespace
	}
}
