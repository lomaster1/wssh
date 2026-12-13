package main

import (
	"crypto/ed25519"
	"strings"
	"testing"

	"github.com/lomaster1/wssh/shared/chains/solana"
	"github.com/lomaster1/wssh/shared/proto"
)

// solToken signs a client-flow token with a Solana key in envelope fm.
func (f *fixture) solToken(k ed25519.PrivateKey, fm solana.Format, edit func(m *proto.Message)) string {
	f.t.Helper()
	m := proto.Message{Flow: proto.FlowClient, Server: "prod-1", Host: f.hostFP, User: "deploy",
		TS: f.now.Unix(), Nonce: strings.Repeat("cd", 32)}
	if edit != nil {
		edit(&m)
	}
	b, err := m.Marshal()
	must(f.t, err)
	sig, err := solana.Sign(k, b, fm)
	must(f.t, err)
	return proto.Token{Namespace: "solana", Account: solana.Address(k), Server: m.Server, TS: m.TS,
		Nonce: m.Nonce, Signature: sig}.String()
}

func (f *fixture) solResponse(k ed25519.PrivateKey, fm solana.Format, msg []byte) string {
	f.t.Helper()
	sig, err := solana.Sign(k, msg, fm)
	must(f.t, err)
	return proto.Response{Namespace: "solana", Account: solana.Address(k), Signature: sig}.String()
}

func TestSolanaClientFlow(t *testing.T) {
	for _, fm := range solana.Formats {
		t.Run(string(fm), func(t *testing.T) {
			f := newFixture(t)
			if code, stderr := f.verify(f.solToken(solKey(1), fm, nil) + "\n"); code != exitOK {
				t.Fatalf("exit %d: %s", code, stderr)
			}
			for _, want := range []string{"result=allow", "account=solana:" + solana.Address(solKey(1)), "sig=" + string(fm), "flow=client"} {
				if !strings.Contains(f.logs.String(), want) {
					t.Errorf("log lacks %q:\n%s", want, f.logs.String())
				}
			}
		})
	}
}

func TestSolanaServerFlow(t *testing.T) {
	for _, fm := range solana.Formats {
		t.Run(string(fm), func(t *testing.T) {
			f := newFixture(t)
			msg, _, _ := f.challenge()
			if code, stderr := f.verifyChallenge(input(msg, f.solResponse(solKey(1), fm, msg))); code != exitOK {
				t.Fatalf("exit %d: %s", code, stderr)
			}
			if !strings.Contains(f.logs.String(), "sig="+string(fm)) {
				t.Errorf("log lacks sig=%s:\n%s", fm, f.logs.String())
			}
		})
	}
}

func TestSolanaDenies(t *testing.T) {
	f := newFixture(t)
	tok := f.solToken(solKey(2), solana.FormatRaw, nil)
	if code, stderr := f.verify(tok + "\n"); code == exitOK || !strings.Contains(stderr, "not in the allowlist") {
		t.Errorf("stranger: exit %d: %s", code, stderr)
	}
	f = newFixture(t)
	tok = f.solToken(solKey(1), solana.FormatOffchainV1, func(m *proto.Message) { m.User = "root" })
	if code, stderr := f.verify(tok + "\n"); code == exitOK || !strings.Contains(stderr, "bad signature") {
		t.Errorf("other user: exit %d: %s", code, stderr)
	}
	// A signature by another key under the allowed account.
	f = newFixture(t)
	other := f.solToken(solKey(2), solana.FormatRaw, nil)
	forged := strings.Replace(other, solana.Address(solKey(2)), solana.Address(solKey(1)), 1)
	if code, stderr := f.verify(forged + "\n"); code == exitOK || !strings.Contains(stderr, "bad signature") {
		t.Errorf("account swap: exit %d: %s", code, stderr)
	}
	// Answer to another challenge.
	f = newFixture(t)
	a, _, _ := f.challenge()
	b, _, _ := f.challenge()
	if code, stderr := f.verifyChallenge(input(a, f.solResponse(solKey(1), solana.FormatOffchainV0, b))); code == exitOK || !strings.Contains(stderr, "bad signature") {
		t.Errorf("foreign challenge: exit %d: %s", code, stderr)
	}
	// Replay.
	f = newFixture(t)
	tok = f.solToken(solKey(1), solana.FormatRaw, nil) + "\n"
	f.verify(tok)
	if code, stderr := f.verify(tok); code == exitOK || !strings.Contains(stderr, "replayed") {
		t.Errorf("replay: exit %d: %s", code, stderr)
	}
	// Extra field is reserved for NEAR.
	f = newFixture(t)
	if code, _ := f.verify(f.solToken(solKey(1), solana.FormatRaw, nil) + ":extra\n"); code == exitOK {
		t.Error("extra field accepted")
	}
}
