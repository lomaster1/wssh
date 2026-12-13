package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lomaster1/wssh/shared/account"
	"github.com/lomaster1/wssh/shared/chains/solana"
)

func TestParseGlobal(t *testing.T) {
	fp := "SHA256:2fl1x8+ACfUB2UA3eV5mXLJY5Wr04K93N7nH6iN4OoY"
	g, rest, err := parseGlobal([]string{"--account", "eip155:0xabc", "--timeout=30s", "--hostkey-fingerprint=" + fp, "-p", "2222", "deploy@host", "uptime"})
	if err != nil {
		t.Fatal(err)
	}
	if g.account != "eip155:0xabc" || g.timeout != 30*time.Second || g.fingerprint != fp {
		t.Fatalf("flags = %+v", g)
	}
	if !slices.Equal(rest, []string{"-p", "2222", "deploy@host", "uptime"}) {
		t.Fatalf("rest = %v", rest)
	}

	// wssh flags after the first ssh argument belong to ssh / the remote command.
	_, rest, err = parseGlobal([]string{"host", "--timeout", "5s"})
	if err != nil || !slices.Equal(rest, []string{"host", "--timeout", "5s"}) {
		t.Fatalf("rest = %v, %v", rest, err)
	}

	// "--" ends wssh flags, so a host may be named like a subcommand.
	g, rest, _ = parseGlobal([]string{"--", "pair"})
	if !g.loginOnly || !slices.Equal(rest, []string{"pair"}) {
		t.Fatalf("rest = %v", rest)
	}

	for _, bad := range [][]string{
		{"--timeout"},
		{"--timeout", "soon"},
		{"--timeout=-1s"},
		{"--hostkey-fingerprint", "MD5:aa"},
	} {
		if _, _, err := parseGlobal(bad); err == nil {
			t.Errorf("%v: expected error", bad)
		}
	}
}

func TestChooseAccount(t *testing.T) {
	a := account.ID{Namespace: "eip155", Account: "0x9b2055d370f73ec7d8a03e965129118dc8f5bf83"}
	b := account.ID{Namespace: "eip155", Account: "0x1234567890abcdef1234567890abcdef12345678"}
	if id, err := chooseAccount([]account.ID{a}, "", ""); err != nil || id != a {
		t.Fatalf("single: %v %v", id, err)
	}
	if _, err := chooseAccount([]account.ID{a, b}, "", ""); err == nil || !strings.Contains(err.Error(), "several accounts") {
		t.Fatalf("ambiguous: %v", err)
	}
	if id, err := chooseAccount([]account.ID{a, b}, "eip155:0x1234567890ABCDEF1234567890abcdef12345678", ""); err != nil || id != b {
		t.Fatalf("flag: %v %v", id, err)
	}
	if id, err := chooseAccount([]account.ID{a, b}, "", b.String()); err != nil || id != b {
		t.Fatalf("default: %v %v", id, err)
	}
	if _, err := chooseAccount([]account.ID{a}, b.String(), ""); err == nil {
		t.Fatal("account outside the session accepted")
	}
	if _, err := chooseAccount(nil, "", ""); err == nil {
		t.Fatal("empty session accepted")
	}
}

func TestNormalizeSignature(t *testing.T) {
	body := strings.Repeat("ab", 64)
	for in, want := range map[string]string{
		"0x" + body + "1b":                  "0x" + body + "1b",
		"0x" + strings.ToUpper(body) + "1C": "0x" + body + "1c",
		"0X" + body + "00":                  "0x" + body + "1b",
		"0x" + body + "01":                  "0x" + body + "1c",
	} {
		got, err := normalizeSignature("eip155", in)
		if err != nil || got != want {
			t.Errorf("normalizeSignature(%q) = %q, %v", in, got, err)
		}
	}
	if _, err := normalizeSignature("eip155", "0x1234"); err == nil {
		t.Fatal("short signature accepted")
	}
}

func TestNormalizeSolanaSignature(t *testing.T) {
	raw := bytes.Repeat([]byte{0x5a}, 64)
	want := solana.EncodeBase58(raw)
	for _, in := range []string{want, " " + want + "\n", hex.EncodeToString(raw), "0x" + hex.EncodeToString(raw),
		base64.StdEncoding.EncodeToString(raw)} {
		if got, err := normalizeSignature("solana", in); err != nil || got != want {
			t.Errorf("normalizeSignature(%q) = %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"", solana.EncodeBase58(raw[:63]), hex.EncodeToString(raw[:63]), "0x" + strings.Repeat("ab", 65)} {
		if _, err := normalizeSignature("solana", in); err == nil {
			t.Errorf("accepted %q", in)
		}
	}
}
