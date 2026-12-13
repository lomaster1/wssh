package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/lomaster1/wssh/shared/chains/near"
	"github.com/lomaster1/wssh/shared/proto"
)

// nearSign signs msg like a NEAR wallet (NEP-413, recipient wssh:<server>).
func nearSign(t *testing.T, k ed25519.PrivateKey, msg []byte) string {
	t.Helper()
	m, err := proto.ParseMessage(msg)
	must(t, err)
	var nonce [32]byte
	_, err = hex.Decode(nonce[:], []byte(m.Nonce))
	must(t, err)
	return near.Sign(k, msg, nonce, near.Recipient(m.Server))
}

func (f *fixture) nearToken(k ed25519.PrivateKey, acct string, edit func(m *proto.Message)) string {
	f.t.Helper()
	m := proto.Message{Flow: proto.FlowClient, Server: "prod-1", Host: f.hostFP, User: "deploy",
		TS: f.now.Unix(), Nonce: strings.Repeat("ef", 32)}
	if edit != nil {
		edit(&m)
	}
	b, err := m.Marshal()
	must(f.t, err)
	return proto.Token{Namespace: "near", Account: acct, Server: m.Server, TS: m.TS, Nonce: m.Nonce,
		Signature: nearSign(f.t, k, b), Extra: near.PublicKey(k)}.String()
}

func TestNEARClientFlow(t *testing.T) {
	f := newFixture(t)
	if code, stderr := f.verify(f.nearToken(solKey(7), "wssh-test.near", nil) + "\n"); code != exitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	for _, want := range []string{"result=allow", "account=near:wssh-test.near", "sig=nep413", "key=ed25519:" + near.PublicKey(solKey(7))} {
		if !strings.Contains(f.logs.String(), want) {
			t.Errorf("log lacks %q:\n%s", want, f.logs.String())
		}
	}
}

func TestNEARServerFlow(t *testing.T) {
	f := newFixture(t)
	msg, _, _ := f.challenge()
	resp := proto.Response{Namespace: "near", Account: "wssh-test.near", Signature: nearSign(t, solKey(7), msg), Extra: near.PublicKey(solKey(7))}.String()
	if code, stderr := f.verifyChallenge(input(msg, resp)); code != exitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
}

func TestNEARDenies(t *testing.T) {
	cases := []struct {
		name, reason string
		tok          func(f *fixture) string
	}{
		{"another key of the account", "with key ed25519:", func(f *fixture) string {
			return f.nearToken(solKey(8), "wssh-test.near", nil)
		}},
		{"account not in the allowlist", "is not in the allowlist", func(f *fixture) string {
			return f.nearToken(solKey(7), "other.near", nil)
		}},
		{"key swapped in the token", "bad signature", func(f *fixture) string {
			tok := f.nearToken(solKey(8), "wssh-test.near", nil)
			return strings.Replace(tok, near.PublicKey(solKey(8)), near.PublicKey(solKey(7)), 1)
		}},
		{"signed for another user", "bad signature", func(f *fixture) string {
			return f.nearToken(solKey(7), "wssh-test.near", func(m *proto.Message) { m.User = "root" })
		}},
		{"no key", "malformed token", func(f *fixture) string {
			tok := f.nearToken(solKey(7), "wssh-test.near", nil)
			return tok[:strings.LastIndex(tok, ":")]
		}},
		{"key with prefix", "malformed token", func(f *fixture) string {
			tok := f.nearToken(solKey(7), "wssh-test.near", nil)
			i := strings.LastIndex(tok, ":")
			return tok[:i] + ":ed25519" + tok[i:]
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			code, stderr := f.verify(c.tok(f) + "\n")
			if code == exitOK || !strings.Contains(stderr, c.reason) {
				t.Fatalf("exit %d: %s", code, stderr)
			}
		})
	}
}
