// Package chains verifies a login signature for any supported namespace.
// Server and client call the same function, so the client checks a wallet's
// signature exactly as the server will.
package chains

import (
	"encoding/hex"
	"errors"

	"github.com/lomaster1/wssh/shared/account"
	"github.com/lomaster1/wssh/shared/chains/evm"
	"github.com/lomaster1/wssh/shared/chains/near"
	"github.com/lomaster1/wssh/shared/chains/solana"
	"github.com/lomaster1/wssh/shared/proto"
)

// Verify checks sig over the canonical login message msg by id. key is the
// public key that travels with NEAR signatures (token extra field) and must
// be empty otherwise. It returns how the message was signed: "personal_sign"
// (EVM), the envelope name (Solana) or "nep413" (NEAR).
func Verify(id account.ID, msg []byte, sig, key string) (string, error) {
	if !account.NeedsKey(id.Namespace) && key != "" {
		return "", errors.New("chains: unexpected public key")
	}
	switch id.Namespace {
	case account.NamespaceEIP155:
		if err := evm.Verify(msg, sig, id.Account); err != nil {
			return "", err
		}
		return "personal_sign", nil
	case account.NamespaceSolana:
		f, err := solana.Verify(msg, sig, id.Account)
		return string(f), err
	case account.NamespaceNEAR:
		// NEP-413 binds the nonce and recipient separately: take them from
		// the message itself, which the signature also covers.
		m, err := proto.ParseMessage(msg)
		if err != nil {
			return "", err
		}
		var nonce [32]byte
		if n, err := hex.Decode(nonce[:], []byte(m.Nonce)); err != nil || n != 32 {
			return "", errors.New("chains: bad nonce")
		}
		if err := near.Verify(msg, nonce, near.Recipient(m.Server), sig, key); err != nil {
			return "", err
		}
		return "nep413", nil
	default:
		return "", account.ErrUnsupportedNamespace
	}
}
