package solana

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"testing"
)

func testKey(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, 32))
}

var loginMsg = []byte("wssh login v1\nSign only if you just ran wssh yourself\nflow: server\nserver: prod-1\n" +
	"host: SHA256:2fl1x8+ACfUB2UA3eV5mXLJY5Wr04K93N7nH6iN4OoY\nuser: deploy\nts: 2026-12-12T14:05:00Z\n" +
	"nonce: " + strings.Repeat("3f", 32))

func TestBase58Vectors(t *testing.T) {
	// Bitcoin base58 test vectors.
	for _, c := range []struct{ hex, b58 string }{
		{"61", "2g"},
		{"626262", "a3gV"},
		{"636363", "aPEr"},
		{"00", "1"},
		{"00000000000000000000", "1111111111"},
		{"00eb15231dfceb60925886b67d065299925915aeb172c06647", "1NS17iag9jJgTHD1VXjvLCEnZuQ3rJDE9L"},
		{"516b6fcd0f", "ABnLTmg"},
		{"572e4794", "3EFU7m"},
		{"ecac89cad93923c02321", "EJDM8drfXA6uyA"},
		{"10c8511e", "Rt5zm"},
		{"00000000000000000000000000000000000000000000000000000000000000", strings.Repeat("1", 31)},
	} {
		b, _ := hex.DecodeString(c.hex)
		if got := EncodeBase58(b); got != c.b58 {
			t.Errorf("encode %s = %s, want %s", c.hex, got, c.b58)
		}
		got, err := DecodeBase58(c.b58, 100)
		if err != nil || !bytes.Equal(got, b) {
			t.Errorf("decode %s = %x, %v", c.b58, got, err)
		}
	}
	for _, s := range []string{"", "0", "O", "I", "l", "abc+", "ab c", strings.Repeat("z", 45)} {
		if _, err := DecodeBase58(s, 44); err == nil {
			t.Errorf("decoded %q", s)
		}
	}
}

// The Anza SDK's own test vectors (solana-sdk offchain-message): the
// serialized v0 messages and their SHA-256 in base58.
func TestOffchainV0AnzaVectors(t *testing.T) {
	key := testKey(1)
	pub := key.Public().(ed25519.PublicKey)
	want := []byte{255, 115, 111, 108, 97, 110, 97, 32, 111, 102, 102, 99, 104, 97, 105, 110, 0, 0, 12, 0,
		84, 101, 115, 116, 32, 77, 101, 115, 115, 97, 103, 101}
	got, ok := Envelope(FormatOffchainV0, []byte("Test Message"), pub)
	if !ok || !bytes.Equal(got, want) {
		t.Fatalf("v0 ascii:\n got %v\nwant %v", got, want)
	}
	if h := sha256.Sum256(got); EncodeBase58(h[:]) != "HG5JydBGjtjTfD3sSn21ys5NTWPpXzmqifiGC2BVUjkD" {
		t.Errorf("v0 ascii hash %s", EncodeBase58(h[:]))
	}
	got, ok = Envelope(FormatOffchainV0, []byte("Тестовое сообщение"), pub)
	if !ok || got[17] != 1 || got[18] != 35 || got[19] != 0 {
		t.Fatalf("v0 utf-8 header: %v", got[:20])
	}
	if h := sha256.Sum256(got); EncodeBase58(h[:]) != "6GXTveatZQLexkX4WeTpJ3E7uk1UojRXpKp43c4ArSun" {
		t.Errorf("v0 utf-8 hash %s", EncodeBase58(h[:]))
	}
}

func TestEnvelopeLayouts(t *testing.T) {
	key := testKey(2)
	pub := key.Public().(ed25519.PublicKey)
	n := len(loginMsg)

	// The login message has newlines: not format 0.
	v0b, _ := Envelope(FormatOffchainV0, loginMsg, pub)
	if v0b[16] != 0 || v0b[17] != 1 || int(v0b[18])|int(v0b[19])<<8 != n || len(v0b) != 20+n {
		t.Errorf("v0 header %v", v0b[:20])
	}

	l, _ := Envelope(FormatOffchainV0Ledger, loginMsg, pub)
	// domain 16 | version | app domain 32 | format | count | signer 32 | len 2 | body
	if len(l) != 16+1+32+1+1+32+2+n || l[16] != 0 || !bytes.Equal(l[17:49], make([]byte, 32)) ||
		l[49] != 1 || l[50] != 1 || !bytes.Equal(l[51:83], pub) || int(l[83])|int(l[84])<<8 != n ||
		!bytes.Equal(l[85:], loginMsg) || string(l[:16]) != SigningDomain {
		t.Errorf("v0 ledger layout wrong: %v", l[:85])
	}

	v1b, _ := Envelope(FormatOffchainV1, loginMsg, pub)
	// domain 16 | version | count | signer 32 | body (no length)
	if len(v1b) != 16+1+1+32+n || v1b[16] != 1 || v1b[17] != 1 || !bytes.Equal(v1b[18:50], pub) || !bytes.Equal(v1b[50:], loginMsg) {
		t.Errorf("v1 layout wrong: %v", v1b[:50])
	}

	// Printable ASCII gets format 0.
	a, _ := Envelope(FormatOffchainV0, []byte("hello"), pub)
	if a[17] != 0 {
		t.Errorf("ascii format %d", a[17])
	}
	if _, ok := Envelope(FormatOffchainV1, []byte{0xff}, pub); ok {
		t.Error("v1 of invalid UTF-8")
	}
	if _, ok := Envelope(FormatOffchainV0, nil, pub); ok {
		t.Error("v0 of an empty message")
	}
}

func TestVerifyAllFormats(t *testing.T) {
	key := testKey(3)
	acct := Address(key)
	for _, f := range Formats {
		sig, err := Sign(key, loginMsg, f)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Verify(loginMsg, sig, acct)
		if err != nil || got != f {
			t.Errorf("%s: got %s, %v", f, got, err)
		}
	}
	// Every v0 format byte the message allows is accepted, not only the
	// one Sign picks.
	pub := key.Public().(ed25519.PublicKey)
	for _, b := range [][]byte{v0(loginMsg, 2), v0Ledger(loginMsg, 2, pub)} {
		if _, err := Verify(loginMsg, EncodeBase58(ed25519.Sign(key, b)), acct); err != nil {
			t.Error(err)
		}
	}
}

func TestVerifyRejects(t *testing.T) {
	key, other := testKey(4), testKey(5)
	acct := Address(key)
	pub := key.Public().(ed25519.PublicKey)
	sig, _ := Sign(key, loginMsg, FormatRaw)
	sign := func(b []byte) string { return EncodeBase58(ed25519.Sign(key, b)) }

	tampered := bytes.Replace(loginMsg, []byte("deploy"), []byte("root"), 1)
	appDomain := v0Ledger(loginMsg, 1, pub)
	appDomain[20] = 7
	twoSigners := append(append([]byte(SigningDomain), 1, 2), append(append([]byte{}, pub...), Address(other)...)...)
	cases := []struct {
		name, sig, acct string
		msg             []byte
		want            error
	}{
		{"other message", sig, acct, tampered, ErrMismatch},
		{"other account", sig, Address(other), loginMsg, ErrMismatch},
		{"ledger with a non-zero application domain", sign(appDomain), acct, loginMsg, ErrMismatch},
		{"v1 with other signers", sign(append(twoSigners, loginMsg...)), acct, loginMsg, ErrMismatch},
		{"v0 with a wrong length", sign(append(v0(loginMsg, 1)[:18], append([]byte{1, 0}, loginMsg...)...)), acct, loginMsg, ErrMismatch},
		{"v2 header", sign(append([]byte(SigningDomain+"\x02\x01"), append(append([]byte{}, pub...), loginMsg...)...)), acct, loginMsg, ErrMismatch},
		{"short signature", EncodeBase58(make([]byte, 63)), acct, loginMsg, ErrSignature},
		{"hex signature", hex.EncodeToString(make([]byte, 64)), acct, loginMsg, ErrSignature},
		{"short key", sig, EncodeBase58(pub[:31]), loginMsg, ErrPublicKey},
		{"system program (all zeros, small order)", sig, strings.Repeat("1", 32), loginMsg, ErrPublicKey},
	}
	for _, c := range cases {
		if _, err := Verify(c.msg, c.sig, c.acct); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
}

// torsion returns the 8 points of order dividing 8 as encodings, found by
// multiplying curve points by the group order L.
func torsion(t *testing.T) map[string]bool {
	t.Helper()
	// L = 2^252 + 27742317777372353535851937790883648493 (RFC 8032).
	l := new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 252), mustInt("27742317777372353535851937790883648493"))
	mul := func(p point, k *big.Int) point {
		r := point{big.NewInt(0), big.NewInt(1)}
		for i := k.BitLen() - 1; i >= 0; i-- {
			r = add(r, r)
			if k.Bit(i) == 1 {
				r = add(r, p)
			}
		}
		return r
	}
	enc := func(p point) string {
		b := p.y.FillBytes(make([]byte, 32))
		for i, j := 0, 31; i < j; i, j = i+1, j-1 {
			b[i], b[j] = b[j], b[i]
		}
		b[31] |= byte(p.x.Bit(0)) << 7
		return string(b)
	}
	found := map[string]bool{}
	for y := int64(2); len(found) < 8 && y < 500; y++ {
		e := make([]byte, 32)
		e[0] = byte(y)
		e[1] = byte(y >> 8)
		p, ok := decodePoint(e)
		if !ok {
			continue
		}
		q := mul(p, l)
		for k := int64(0); k < 8; k++ {
			found[enc(mul(q, big.NewInt(k)))] = true
		}
	}
	if len(found) != 8 {
		t.Fatalf("found %d torsion points", len(found))
	}
	return found
}

func mustInt(s string) *big.Int {
	n, _ := new(big.Int).SetString(s, 10)
	return n
}

func TestSmallOrderKeysRejected(t *testing.T) {
	for e := range torsion(t) {
		if !smallOrder([]byte(e)) {
			t.Errorf("%x not detected", e)
		}
		if _, err := ParsePublicKey(EncodeBase58([]byte(e))); !errors.Is(err, ErrPublicKey) {
			t.Errorf("%x accepted as a key", e)
		}
	}
	// Why: with the identity as public key, R = identity and S = 0 verify
	// for any message in crypto/ed25519.
	id := append([]byte{1}, make([]byte, 31)...)
	forged := append(append([]byte{}, id...), make([]byte, 32)...)
	if !ed25519.Verify(id, loginMsg, forged) {
		t.Skip("crypto/ed25519 rejects small-order keys itself now")
	}
	if _, err := Verify(loginMsg, EncodeBase58(forged), EncodeBase58(id)); !errors.Is(err, ErrPublicKey) {
		t.Errorf("forgery with the identity key: %v", err)
	}
}

func TestRealKeysAccepted(t *testing.T) {
	for i := range 50 {
		k := testKey(byte(i))
		if _, err := ParsePublicKey(Address(k)); err != nil {
			t.Fatalf("key %d: %v", i, err)
		}
	}
	// A non-canonical y (>= p) is not a key.
	b := bytes.Repeat([]byte{0xff}, 32)
	b[31] = 0x7f
	if _, err := ParsePublicKey(EncodeBase58(b)); err == nil {
		t.Error("y >= p accepted")
	}
}

func FuzzVerify(f *testing.F) {
	key := testKey(9)
	sig, _ := Sign(key, loginMsg, FormatOffchainV1)
	f.Add(loginMsg, sig, Address(key))
	f.Add([]byte("x"), "1", "1")
	f.Fuzz(func(t *testing.T, msg []byte, sig, acct string) {
		fm, err := Verify(msg, sig, acct)
		if err == nil && fm == "" {
			t.Fatal("verified without a format")
		}
	})
}
