package evm

import (
	"encoding/hex"
	"errors"
	"testing"
)

func TestKeccakIsLegacy(t *testing.T) {
	// keccak256("") differs from sha3-256("").
	got := hex.EncodeToString(keccak256(nil))
	if got != "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470" {
		t.Fatalf("keccak256(\"\") = %s", got)
	}
}

func TestAddressOfKnownKey(t *testing.T) {
	if got := Address(testKey(t, testKeyHex)); got != testAddress {
		t.Fatalf("Address = %s, want %s", got, testAddress)
	}
}

func TestPersonalHashKnownAnswer(t *testing.T) {
	// hashMessage("hello world") from ethers.js / EIP-191 version 0x45.
	got := hex.EncodeToString(PersonalHash([]byte("hello world")))
	want := "d9eba16ed0ecae432b71fe008c98cc872bb4cc214d3220a36f365326cf807d68"
	if got != want {
		t.Fatalf("PersonalHash = %s, want %s", got, want)
	}
}

func TestSignRecoverRoundTrip(t *testing.T) {
	key := testKey(t, testKeyHex)
	msg := []byte("wssh round trip")
	sigHex := SignPersonal(key, msg)
	sig, err := ParseSignature(sigHex)
	if err != nil {
		t.Fatal(err)
	}
	if sig[64] != 27 && sig[64] != 28 {
		t.Fatalf("v = %d, want 27 or 28", sig[64])
	}
	if err := Verify(msg, sigHex, testAddress); err != nil {
		t.Fatal(err)
	}
	// v in {0, 1} is accepted too.
	sig[64] -= 27
	addr, err := RecoverAddress(msg, sig)
	if err != nil || addr != testAddress {
		t.Fatalf("v-normalized recover = %s, %v", addr, err)
	}
	// Uppercase account compares equal.
	if err := Verify(msg, sigHex, "0xF39FD6E51AAD88F6F4CE6AB8827279CFFFB92266"); err != nil {
		t.Fatal(err)
	}
	// Another message does not verify.
	if err := Verify([]byte("other"), sigHex, testAddress); !errors.Is(err, ErrMismatch) {
		t.Fatalf("other message: %v", err)
	}
}

func TestHighSRejected(t *testing.T) {
	key := testKey(t, testKeyHex)
	msg := []byte("malleable")
	sig, _ := ParseSignature(SignPersonal(key, msg))
	if _, err := RecoverAddress(msg, highSVariant(sig)); !errors.Is(err, ErrHighS) {
		t.Fatalf("high-s: %v", err)
	}
}

func TestParseSignature(t *testing.T) {
	for _, s := range []string{"", "0x", "0x00", "00" + string(make([]byte, 130)), "0x" + string(make([]byte, 130))} {
		if _, err := ParseSignature(s); err == nil {
			t.Errorf("ParseSignature(%q) accepted", s)
		}
	}
}

func FuzzRecoverAddress(f *testing.F) {
	key := testKey(f, testKeyHex)
	sig, _ := ParseSignature(SignPersonal(key, []byte("seed")))
	f.Add([]byte("seed"), sig)
	f.Fuzz(func(t *testing.T, msg, sig []byte) {
		_, _ = RecoverAddress(msg, sig) // must not panic
	})
}
