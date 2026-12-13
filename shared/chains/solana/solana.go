// Package solana verifies Solana message signatures (SPEC 10, stage 2).
//
// An account is an ed25519 public key in base58; a signature is 64 bytes in
// base58. Wallets either sign the message bytes as they are (solana_signMessage
// with plain text, as Tangem does) or wrap them in an off-chain message
// envelope first (hardware wallets). The token does not say which, so Verify
// tries every envelope that can be built from the message and the key alone:
//
//   - raw: the message itself;
//   - offchain-v0 (Anza SDK, solana-sdk offchain-message):
//     "\xffsolana offchain" | 0x00 | format | u16le len | message;
//   - offchain-v0-ledger (the original proposal, Ledger's app-solana):
//     "\xffsolana offchain" | 0x00 | application domain (32) | format |
//     signer count | signers | u16le len | message, with the application
//     domain all zeros and the signer list [account];
//   - offchain-v1 (sRFC 38): "\xffsolana offchain" | 0x01 | signer count |
//     signers | message, with the signer list [account].
//
// The message format byte of v0 (0 restricted ASCII, 1 limited UTF-8,
// 2 extended UTF-8) is tried for every value the message satisfies.
package solana

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"unicode/utf8"
)

// SigningDomain starts every off-chain message.
const SigningDomain = "\xffsolana offchain"

// Format names the envelope a signature was made over.
type Format string

// Envelopes.
const (
	FormatRaw              Format = "raw"
	FormatOffchainV0       Format = "offchain-v0"
	FormatOffchainV0Ledger Format = "offchain-v0-ledger"
	FormatOffchainV1       Format = "offchain-v1"
)

// Formats lists the envelopes in the order Verify tries them.
var Formats = []Format{FormatRaw, FormatOffchainV0, FormatOffchainV0Ledger, FormatOffchainV1}

// Limits of v0 message formats 0 and 1 (Anza: PACKET_DATA_SIZE 1232 minus
// the 20-byte header) and 2 (u16 max minus the header).
const (
	maxLimitedLen  = 1212
	maxExtendedLen = 65515
)

// Errors.
var (
	ErrPublicKey = errors.New("solana: invalid public key")
	ErrSignature = errors.New("solana: malformed signature")
	ErrMismatch  = errors.New("solana: signature is not from the claimed account")
)

// Base58 lengths: 32 bytes are at most 44 characters, 64 bytes at most 88.
const (
	maxKeyLen = 44
	maxSigLen = 88
)

// ParsePublicKey decodes a base58 account. It rejects anything that is not
// 32 bytes, not a curve point, or a point of small order.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	b, err := DecodeBase58(s, maxKeyLen)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, ErrPublicKey
	}
	if smallOrder(b) {
		return nil, ErrPublicKey
	}
	return ed25519.PublicKey(b), nil
}

// ParseSignature decodes a base58 signature of 64 bytes.
func ParseSignature(s string) ([]byte, error) {
	b, err := DecodeBase58(s, maxSigLen)
	if err != nil || len(b) != ed25519.SignatureSize {
		return nil, ErrSignature
	}
	return b, nil
}

// printableASCII is v0 format 0: bytes 0x20..0x7e only.
func printableASCII(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

// v0Formats returns the v0 format bytes msg satisfies.
func v0Formats(msg []byte) []byte {
	if len(msg) == 0 || !utf8.Valid(msg) {
		return nil
	}
	var f []byte
	if len(msg) <= maxLimitedLen {
		if printableASCII(msg) {
			f = append(f, 0)
		}
		f = append(f, 1)
	}
	if len(msg) <= maxExtendedLen {
		f = append(f, 2)
	}
	return f
}

func v0(msg []byte, format byte) []byte {
	b := append([]byte(SigningDomain), 0, format)
	b = binary.LittleEndian.AppendUint16(b, uint16(len(msg)))
	return append(b, msg...)
}

func v0Ledger(msg []byte, format byte, signer ed25519.PublicKey) []byte {
	b := append([]byte(SigningDomain), 0)
	b = append(b, make([]byte, 32)...) // application domain
	b = append(b, format, 1)
	b = append(b, signer...)
	b = binary.LittleEndian.AppendUint16(b, uint16(len(msg)))
	return append(b, msg...)
}

func v1(msg []byte, signer ed25519.PublicKey) []byte {
	b := append([]byte(SigningDomain), 1, 1)
	b = append(b, signer...)
	return append(b, msg...)
}

// Envelope returns the bytes a wallet signs for msg in format f, with the
// v0 format byte a wallet would pick (the lowest msg satisfies). ok is false
// if msg cannot be sent in that envelope.
func Envelope(f Format, msg []byte, signer ed25519.PublicKey) (b []byte, ok bool) {
	if f == FormatRaw {
		return msg, true
	}
	all := candidates(f, msg, signer)
	if len(all) == 0 {
		return nil, false
	}
	return all[0], true
}

// candidates returns every byte string format f allows for msg.
func candidates(f Format, msg []byte, signer ed25519.PublicKey) [][]byte {
	var out [][]byte
	switch f {
	case FormatRaw:
		out = append(out, msg)
	case FormatOffchainV0:
		for _, fb := range v0Formats(msg) {
			out = append(out, v0(msg, fb))
		}
	case FormatOffchainV0Ledger:
		for _, fb := range v0Formats(msg) {
			out = append(out, v0Ledger(msg, fb, signer))
		}
	case FormatOffchainV1:
		if len(msg) > 0 && utf8.Valid(msg) {
			out = append(out, v1(msg, signer))
		}
	}
	return out
}

// Verify checks a base58 signature over msg by the base58 account and
// returns the envelope it was made over.
func Verify(msg []byte, sig, acct string) (Format, error) {
	pub, err := ParsePublicKey(acct)
	if err != nil {
		return "", err
	}
	s, err := ParseSignature(sig)
	if err != nil {
		return "", err
	}
	for _, f := range Formats {
		for _, b := range candidates(f, msg, pub) {
			if ed25519.Verify(pub, b, s) {
				return f, nil
			}
		}
	}
	return "", ErrMismatch
}

// Address returns the base58 account of a key.
func Address(key ed25519.PrivateKey) string {
	return EncodeBase58(key.Public().(ed25519.PublicKey))
}

// Sign signs msg in envelope f as a wallet would and returns the base58
// signature. For tests and the devsigner.
func Sign(key ed25519.PrivateKey, msg []byte, f Format) (string, error) {
	b, ok := Envelope(f, msg, key.Public().(ed25519.PublicKey))
	if !ok {
		return "", fmt.Errorf("solana: message cannot be sent as %s", f)
	}
	return EncodeBase58(ed25519.Sign(key, b)), nil
}
