// Package wc is a minimal dApp side of WalletConnect v2: pairing over the
// relay, a session with one wallet, and personal_sign requests (SPEC 6.6).
//
// Protocol pieces implemented here:
//
//   - relay: JSON-RPC over WebSocket (irn_subscribe, irn_publish,
//     irn_subscription), authenticated with an EdDSA JWT whose issuer is a
//     did:key of a client ed25519 key;
//   - envelopes: ChaCha20-Poly1305 with a 12-byte random nonce, type 0
//     (symmetric key only) and type 1 (sender public key in front);
//   - keys: X25519 key agreement, HKDF-SHA256 without salt or info, topic =
//     sha256(symKey);
//   - sign protocol: wc_sessionPropose, wc_sessionSettle, wc_sessionRequest,
//     wc_sessionDelete, wc_sessionPing/Update/Extend/Event.
//
// Parts of the envelope, key derivation and relay-auth code are adapted from
// github.com/tranvictor/jarvis/walletconnect (MIT, Copyright © 2018 Victor
// Tran; see LICENSE-jarvis in this directory). Compatibility with the
// official JS SDK is checked against testdata/vectors.json.
package wc

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	envelopeType0 byte = 0 // 0x00 || iv(12) || sealed
	envelopeType1 byte = 1 // 0x01 || senderPub(32) || iv(12) || sealed
	ivSize             = chacha20poly1305.NonceSize
	keySize            = 32
)

// newKey returns 32 random bytes (a symmetric key or a random sub claim).
func newKey() ([]byte, error) {
	k := make([]byte, keySize)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	return k, nil
}

// topicOf is the relay topic for a symmetric key: hex(sha256(key)).
func topicOf(symKey []byte) string {
	h := sha256.Sum256(symKey)
	return hex.EncodeToString(h[:])
}

func newX25519() (*ecdh.PrivateKey, error) {
	return ecdh.X25519().GenerateKey(rand.Reader)
}

// deriveSymKey is the session key both sides compute after the proposal:
// HKDF-SHA256(X25519(self, peer)), no salt, no info, 32 bytes.
func deriveSymKey(self *ecdh.PrivateKey, peerPubHex string) ([]byte, error) {
	raw, err := hex.DecodeString(peerPubHex)
	if err != nil || len(raw) != keySize {
		return nil, fmt.Errorf("peer public key is not 32 bytes of hex")
	}
	pub, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return nil, err
	}
	shared, err := self.ECDH(pub)
	if err != nil {
		return nil, err
	}
	return hkdf.Key(sha256.New, shared, nil, "", keySize)
}

// seal encrypts a type 0 envelope and returns it in standard base64. iv is
// random when nil (tests pass a fixed one).
func seal(symKey, plaintext, iv []byte) (string, error) {
	aead, err := chacha20poly1305.New(symKey)
	if err != nil {
		return "", err
	}
	if iv == nil {
		iv = make([]byte, ivSize)
		if _, err := rand.Read(iv); err != nil {
			return "", err
		}
	}
	if len(iv) != ivSize {
		return "", errors.New("bad iv size")
	}
	env := make([]byte, 0, 1+ivSize+len(plaintext)+aead.Overhead())
	env = append(env, envelopeType0)
	env = append(env, iv...)
	env = aead.Seal(env, iv, plaintext, nil)
	return base64.StdEncoding.EncodeToString(env), nil
}

// open decrypts a type 0 or type 1 envelope.
func open(symKey []byte, encoded string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("envelope is not base64: %w", err)
	}
	if len(raw) == 0 {
		return nil, errors.New("empty envelope")
	}
	var body []byte
	switch raw[0] {
	case envelopeType0:
		body = raw[1:]
	case envelopeType1:
		if len(raw) < 1+keySize {
			return nil, errors.New("short type 1 envelope")
		}
		body = raw[1+keySize:]
	default:
		return nil, fmt.Errorf("unsupported envelope type %d", raw[0])
	}
	aead, err := chacha20poly1305.New(symKey)
	if err != nil {
		return nil, err
	}
	if len(body) < ivSize+aead.Overhead() {
		return nil, errors.New("short envelope")
	}
	pt, err := aead.Open(nil, body[:ivSize], body[ivSize:], nil)
	if err != nil {
		return nil, errors.New("envelope does not decrypt with the topic key")
	}
	return pt, nil
}

// ecdhX25519Private wraps raw X25519 private key bytes.
func ecdhX25519Private(b []byte) (*ecdh.PrivateKey, error) {
	return ecdh.X25519().NewPrivateKey(b)
}
