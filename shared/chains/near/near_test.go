package near

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/lomaster1/wssh/shared/chains/solana"
)

// A signature made by a real wallet, published in NEAR's backend
// authentication guide (docs.near.org/web3-apps/backend/backend.md,
// near-api-examples verify-signature.ts): message "log me in", recipient
// "http://localhost:3000", nonce 0..31, no callbackUrl.
func TestWalletVector(t *testing.T) {
	sig, _ := base64.StdEncoding.DecodeString("IfModLa3g3czlyPhkg/LSkTFSy7XCGreStZJTDIO1m3viEnYFLdXfpz1gYUVKYv3W2vwcV77TmGEzc9y0Nz+AA==")
	var nonce [32]byte
	for i := range nonce {
		nonce[i] = byte(i)
	}
	err := Verify([]byte("log me in"), nonce, "http://localhost:3000", solana.EncodeBase58(sig), "ed25519:AtH7GEjv2qmBVoT8qoRhWXizXM5CC12DC6tiqY9iNoRm")
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify([]byte("log me out"), nonce, "http://localhost:3000", solana.EncodeBase58(sig), "AtH7GEjv2qmBVoT8qoRhWXizXM5CC12DC6tiqY9iNoRm"); !errors.Is(err, ErrMismatch) {
		t.Fatalf("other message: %v", err)
	}
}

func TestPayloadLayout(t *testing.T) {
	var nonce [32]byte
	nonce[0], nonce[31] = 0xaa, 0xbb
	got := Payload([]byte("hi"), nonce, "wssh:prod-1")
	want := "9d010080" + // tag 2^31+413, u32 LE
		"02000000" + "6869" + // message
		"aa" + strings.Repeat("00", 30) + "bb" + // nonce, no length
		"0b000000" + hex.EncodeToString([]byte("wssh:prod-1")) + // recipient
		"00" // callbackUrl None
	if hex.EncodeToString(got) != want {
		t.Fatalf("payload\n got %x\nwant %s", got, want)
	}
}

func TestSignVerify(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	var nonce [32]byte
	nonce[5] = 1
	msg := []byte("wssh login v1\nline")
	sig := Sign(key, msg, nonce, Recipient("prod-1"))
	if err := Verify(msg, nonce, "wssh:prod-1", sig, PublicKey(key)); err != nil {
		t.Fatal(err)
	}
	other := nonce
	other[5] = 2
	for name, err := range map[string]error{
		"other nonce":     Verify(msg, other, "wssh:prod-1", sig, PublicKey(key)),
		"other recipient": Verify(msg, nonce, "wssh:prod-2", sig, PublicKey(key)),
		"other key":       Verify(msg, nonce, "wssh:prod-1", sig, PublicKey(ed25519.NewKeyFromSeed(make([]byte, 32)))),
	} {
		if !errors.Is(err, ErrMismatch) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := Verify(msg, nonce, "wssh:prod-1", sig, "11111111111111111111111111111111"); !errors.Is(err, ErrPublicKey) {
		t.Errorf("small-order key: %v", err)
	}
	if err := Verify(msg, nonce, "wssh:prod-1", "abc", PublicKey(key)); !errors.Is(err, ErrSignature) {
		t.Errorf("short signature: %v", err)
	}
}

func TestAccountIDs(t *testing.T) {
	for _, ok := range []string{"alice.near", "a1", "bob_smith.near", "sub.alice-1.near", "maguila.testnet",
		strings.Repeat("ab", 32), "0x" + strings.Repeat("a", 40)} {
		if !ValidAccountID(ok) {
			t.Errorf("rejected %q", ok)
		}
	}
	for _, bad := range []string{"a", "Alice.near", "alice..near", ".alice", "alice.", "alice-.near", "_a", "a b",
		"alice@near", strings.Repeat("a", 65), "alice:near"} {
		if ValidAccountID(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}

func FuzzVerify(f *testing.F) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	var nonce [32]byte
	msg := []byte("wssh login v1\nline")
	f.Add(msg, nonce[:], "wssh:prod-1", Sign(key, msg, nonce, "wssh:prod-1"), PublicKey(key))
	f.Add([]byte("x"), []byte{1}, "", "1", "ed25519:1")
	f.Fuzz(func(t *testing.T, msg, n []byte, recipient, sig, key string) {
		var nonce [32]byte
		copy(nonce[:], n)
		if Verify(msg, nonce, recipient, sig, key) == nil {
			// Whatever verified must be a real key and a 64-byte signature.
			if _, err := ParsePublicKey(key); err != nil {
				t.Fatal("verified with an invalid key")
			}
			if b, err := ParseSignature(sig); err != nil || len(b) != 64 {
				t.Fatal("verified with a malformed signature")
			}
		}
	})
}
