// Package evm verifies EIP-191 personal_sign signatures (SPEC 4.6).
//
// Only externally owned accounts are supported; EIP-1271 contract wallets
// would need RPC access and are out of scope.
package evm

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/sha3"
)

// Errors.
var (
	ErrSignatureFormat = errors.New("evm: malformed signature")
	ErrHighS           = errors.New("evm: signature has high s (EIP-2)")
	ErrRecover         = errors.New("evm: cannot recover public key")
	ErrMismatch        = errors.New("evm: signature is not from the claimed account")
)

// keccak256 is the legacy Keccak-256 used by Ethereum, not SHA3-256.
func keccak256(parts ...[]byte) []byte {
	h := sha3.NewLegacyKeccak256()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// PersonalHash returns keccak256("\x19Ethereum Signed Message:\n" + len(msg) + msg).
func PersonalHash(msg []byte) []byte {
	prefix := "\x19Ethereum Signed Message:\n" + strconv.Itoa(len(msg))
	return keccak256([]byte(prefix), msg)
}

// ParseSignature decodes "0x" followed by 130 hex digits (r || s || v).
// Either case is accepted here; protocol parsers enforce lowercase.
func ParseSignature(s string) ([]byte, error) {
	h, ok := strings.CutPrefix(s, "0x")
	if !ok || len(h) != 130 {
		return nil, ErrSignatureFormat
	}
	b, err := hex.DecodeString(h)
	if err != nil {
		return nil, ErrSignatureFormat
	}
	return b, nil
}

// RecoverAddress returns the lowercase 0x address that produced a 65-byte
// r || s || v personal_sign signature over msg. v may be 27/28 or 0/1;
// high-s signatures are rejected.
func RecoverAddress(msg, sig []byte) (string, error) {
	if len(sig) != 65 {
		return "", ErrSignatureFormat
	}
	v := sig[64]
	if v >= 27 {
		v -= 27
	}
	if v > 1 {
		return "", fmt.Errorf("%w: bad v", ErrSignatureFormat)
	}
	var r, s secp256k1.ModNScalar
	if r.SetByteSlice(sig[:32]) || r.IsZero() {
		return "", fmt.Errorf("%w: bad r", ErrSignatureFormat)
	}
	if s.SetByteSlice(sig[32:64]) || s.IsZero() {
		return "", fmt.Errorf("%w: bad s", ErrSignatureFormat)
	}
	if s.IsOverHalfOrder() {
		return "", ErrHighS
	}
	compact := make([]byte, 65)
	compact[0] = 27 + v // uncompressed-key recovery code
	copy(compact[1:], sig[:64])
	pub, _, err := ecdsa.RecoverCompact(compact, PersonalHash(msg))
	if err != nil {
		return "", ErrRecover
	}
	return pubkeyAddress(pub), nil
}

func pubkeyAddress(pub *secp256k1.PublicKey) string {
	raw := pub.SerializeUncompressed() // 0x04 || X || Y
	return "0x" + hex.EncodeToString(keccak256(raw[1:])[12:])
}

// Verify checks that sigHex is a valid personal_sign signature over msg by
// account (a 0x address, compared case-insensitively).
func Verify(msg []byte, sigHex, account string) error {
	sig, err := ParseSignature(sigHex)
	if err != nil {
		return err
	}
	addr, err := RecoverAddress(msg, sig)
	if err != nil {
		return err
	}
	if !strings.EqualFold(addr, account) {
		return ErrMismatch
	}
	return nil
}

// Address returns the lowercase 0x address of a private key.
func Address(key *secp256k1.PrivateKey) string { return pubkeyAddress(key.PubKey()) }

// SignPersonal signs msg the way a wallet's personal_sign does and returns
// "0x" + hex(r || s || v) with v in {27, 28} and low s. It exists for tests
// and the devsigner test build; release builds never hold a private key.
func SignPersonal(key *secp256k1.PrivateKey, msg []byte) string {
	compact := ecdsa.SignCompact(key, PersonalHash(msg), false) // v || r || s
	out := make([]byte, 65)
	copy(out, compact[1:])
	out[64] = compact[0]
	return "0x" + hex.EncodeToString(out)
}
