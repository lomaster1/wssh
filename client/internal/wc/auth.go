package wc

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/url"
	"time"
)

// didKey encodes an ed25519 public key as did:key: multicodec 0xed01 and
// multibase base58btc ("z").
func didKey(pub ed25519.PublicKey) string {
	b := append([]byte{0xed, 0x01}, pub...)
	return "did:key:z" + base58(b)
}

const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

func base58(b []byte) string {
	n := new(big.Int).SetBytes(b)
	radix, mod := big.NewInt(58), new(big.Int)
	var out []byte
	for n.Sign() > 0 {
		n.DivMod(n, radix, mod)
		out = append(out, base58Alphabet[mod.Int64()])
	}
	for _, c := range b {
		if c != 0 {
			break
		}
		out = append(out, '1')
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return string(out)
}

// relayJWT is the relay auth token: header {alg: EdDSA, typ: JWT}, claims
// {iss: did:key, sub, aud: relay URL, iat, exp}, base64url without padding.
// Field order matches @walletconnect/relay-auth.
func relayJWT(key ed25519.PrivateKey, sub, aud string, iat time.Time, ttl time.Duration) (string, error) {
	header := struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
	}{"EdDSA", "JWT"}
	claims := struct {
		Iss string `json:"iss"`
		Sub string `json:"sub"`
		Aud string `json:"aud"`
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
	}{didKey(key.Public().(ed25519.PublicKey)), sub, aud, iat.Unix(), iat.Add(ttl).Unix()}
	h, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	c, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	input := enc.EncodeToString(h) + "." + enc.EncodeToString(c)
	return input + "." + enc.EncodeToString(ed25519.Sign(key, []byte(input))), nil
}

// pairingURI is the wc: URI shown as a QR code.
func pairingURI(symKey []byte, expiry int64) string {
	q := url.Values{}
	q.Set("relay-protocol", "irn")
	q.Set("symKey", fmt.Sprintf("%x", symKey))
	q.Set("expiryTimestamp", fmt.Sprint(expiry))
	// Wallets parse the query, so the parameter order does not matter.
	return "wc:" + topicOf(symKey) + "@2?" + q.Encode()
}
