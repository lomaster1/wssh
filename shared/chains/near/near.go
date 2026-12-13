// Package near verifies NEP-413 message signatures (SPEC 10, stage 3).
//
// A NEP-413 signature is ed25519 over
//
//	sha256(borsh(u32 tag = 2^31 + 413) || borsh(Payload))
//	Payload { message: string, nonce: [u8; 32], recipient: string, callbackUrl: Option<string> }
//
// (borsh: u32 little-endian, string = u32 LE length + UTF-8 bytes, fixed
// array without length, Option = 0x00 for None). For wssh the message is the
// canonical login message, the nonce is the 32 bytes of its "nonce" field,
// the recipient is "wssh:<server>" and callbackUrl is None.
//
// NEAR has no way to tell from a signature which account it belongs to:
// an account holds any number of keys, and checking them needs RPC, which the
// server never does. The public key therefore travels with the signature and
// the allowlist names account and key together.
package near

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"regexp"

	"github.com/lomaster1/wssh/shared/chains/solana"
)

// Tag is the NEP-413 prefix tag, 2^31 + 413.
const Tag uint32 = 1<<31 + 413

// KeyPrefix starts a NEAR public key in text form.
const KeyPrefix = "ed25519:"

// Errors.
var (
	ErrPublicKey = errors.New("near: invalid public key")
	ErrSignature = errors.New("near: malformed signature")
	ErrMismatch  = errors.New("near: signature does not match")
)

// accountRe is nearcore's account ID rule; length 2..64 is checked apart.
var accountRe = regexp.MustCompile(`^(([a-z\d]+[-_])*[a-z\d]+\.)*([a-z\d]+[-_])*[a-z\d]+$`)

// ValidAccountID reports whether s is a valid NEAR account ID (named, such
// as alice.near, or implicit, 64 hex digits).
func ValidAccountID(s string) bool {
	return len(s) >= 2 && len(s) <= 64 && accountRe.MatchString(s)
}

// Recipient is the NEP-413 recipient for a login to server.
func Recipient(server string) string { return "wssh:" + server }

func borshString(b []byte, s []byte) []byte {
	b = binary.LittleEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

// Payload returns borsh(tag) || borsh(Payload) with callbackUrl None.
func Payload(message []byte, nonce [32]byte, recipient string) []byte {
	b := binary.LittleEndian.AppendUint32(nil, Tag)
	b = borshString(b, message)
	b = append(b, nonce[:]...)
	b = borshString(b, []byte(recipient))
	return append(b, 0) // callbackUrl: None
}

// Hash is what the key signs.
func Hash(message []byte, nonce [32]byte, recipient string) [32]byte {
	return sha256.Sum256(Payload(message, nonce, recipient))
}

// ParsePublicKey decodes a base58 ed25519 key, with or without the
// "ed25519:" prefix, and rejects small-order points like the Solana parser.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	if len(s) > len(KeyPrefix) && s[:len(KeyPrefix)] == KeyPrefix {
		s = s[len(KeyPrefix):]
	}
	k, err := solana.ParsePublicKey(s)
	if err != nil {
		return nil, ErrPublicKey
	}
	return k, nil
}

// ParseSignature decodes a base58 signature of 64 bytes.
func ParseSignature(s string) ([]byte, error) {
	b, err := solana.ParseSignature(s)
	if err != nil {
		return nil, ErrSignature
	}
	return b, nil
}

// Verify checks a base58 signature by the base58 key over the NEP-413
// payload of message.
func Verify(message []byte, nonce [32]byte, recipient, sig, key string) error {
	pub, err := ParsePublicKey(key)
	if err != nil {
		return err
	}
	s, err := ParseSignature(sig)
	if err != nil {
		return err
	}
	h := Hash(message, nonce, recipient)
	if !ed25519.Verify(pub, h[:], s) {
		return ErrMismatch
	}
	return nil
}

// Sign signs like a NEAR wallet and returns the signature in base58. For
// tests and the devsigner.
func Sign(key ed25519.PrivateKey, message []byte, nonce [32]byte, recipient string) string {
	h := Hash(message, nonce, recipient)
	return solana.EncodeBase58(ed25519.Sign(key, h[:]))
}

// PublicKey returns the base58 public key of key, without prefix.
func PublicKey(key ed25519.PrivateKey) string {
	return solana.EncodeBase58(key.Public().(ed25519.PublicKey))
}
