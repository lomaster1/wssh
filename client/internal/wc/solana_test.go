package wc

import (
	"bytes"
	"crypto/ed25519"
	"strings"
	"testing"

	"github.com/lomaster1/wssh/shared/account"
	"github.com/lomaster1/wssh/shared/chains/solana"
)

func TestSolanaSession(t *testing.T) {
	ctx := testCtx(t)
	f := newFakeRelay(t)
	w := newFakeWallet(t, f).withSolana()
	var updates []*Session
	c, err := pairWith(t, ctx, f, w, testOpts(f, &updates))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ns := w.proposal.OptionalNamespaces["solana"]
	if len(ns.Chains) != 1 || ns.Chains[0] != "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp" || len(ns.Methods) != 1 || ns.Methods[0] != "solana_signMessage" {
		t.Errorf("solana namespace in the proposal: %+v", ns)
	}
	accts := c.Session().ParsedAccounts()
	if len(accts) != 2 {
		t.Fatalf("accounts: %+v", accts)
	}
	sol := accts[1]
	want := account.ID{Namespace: "solana", Account: solana.Address(fakeSolanaKey)}
	if sol.ID != want || sol.ChainID != SolanaChainMainnet {
		t.Fatalf("solana account: %+v", sol)
	}
	<-w.requests // settle ack

	msg := []byte("wssh login v1\nline two")
	sig, err := c.SolanaSignMessage(ctx, sol.ChainID, sol.Address, msg)
	if err != nil {
		t.Fatal(err)
	}
	if f, err := solana.Verify(msg, sig, sol.Address); err != nil || f != solana.FormatRaw {
		t.Fatalf("signature: %s %v", f, err)
	}
	m := <-w.requests
	for _, part := range []string{`"method":"solana_signMessage"`, `"chainId":"` + SolanaChainMainnet + `"`,
		`"message":"` + solana.EncodeBase58(msg) + `"`, `"pubkey":"` + sol.Address + `"`} {
		if !strings.Contains(string(m.Params), part) {
			t.Errorf("request lacks %s: %s", part, m.Params)
		}
	}
	// A wrong pubkey is declined by the wallet.
	if _, err := c.SolanaSignMessage(ctx, sol.ChainID, solana.Address(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{4}, 32))), msg); err == nil {
		t.Error("signed for a foreign key")
	}
}

func TestSolanaOnlyWallet(t *testing.T) {
	ctx := testCtx(t)
	f := newFakeRelay(t)
	w := newFakeWallet(t, f)
	w.accounts = []string{SolanaChainMainnet + ":" + solana.Address(fakeSolanaKey)}
	var updates []*Session
	c, err := pairWith(t, ctx, f, w, testOpts(f, &updates))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if a := c.Session().ParsedAccounts(); len(a) != 1 || a[0].ID.Namespace != "solana" {
		t.Fatalf("accounts: %+v", a)
	}
}
