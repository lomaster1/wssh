package wc

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/lomaster1/wssh/shared/chains/evm"
)

// TestLiveRelay pairs, signs, reopens and disconnects through the public
// WalletConnect relay, with the fake wallet on the other side. It checks
// that the relay accepts our JWT, ids, tags and envelopes. Opt-in, because
// it needs a Reown project ID and the network:
//
//	WSSH_LIVE_PROJECT_ID=<id> go test -run TestLiveRelay -v ./internal/wc
func TestLiveRelay(t *testing.T) {
	id := os.Getenv("WSSH_LIVE_PROJECT_ID")
	if id == "" {
		t.Skip("set WSSH_LIVE_PROJECT_ID to run against the public relay")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	seed, _ := newKey()
	w := newFakeWalletAt(t, DefaultRelayURL, id, seed)
	opts := Options{ProjectID: id}

	start := time.Now()
	c, err := pairWith(t, ctx, nil, w, opts)
	if err != nil {
		t.Fatalf("pair: %v", err)
	}
	t.Logf("paired in %s, session topic %s…", time.Since(start).Round(time.Millisecond), c.Session().Topic[:12])
	a := c.Session().ParsedAccounts()[0]
	msg := []byte("wssh login v1\nlive relay test")
	start = time.Now()
	sig, err := c.PersonalSign(ctx, a.ChainID, a.Address, msg)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := evm.Verify(msg, strings.ToLower(sig), a.ID.Account); err != nil {
		t.Fatalf("signature: %v", err)
	}
	t.Logf("signed in %s", time.Since(start).Round(time.Millisecond))
	_ = c.Close()

	// A later run: reconnect with the stored session.
	c2, err := Open(ctx, opts, c.Session())
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer c2.Close()
	if _, err := c2.PersonalSign(ctx, a.ChainID, a.Address, msg); err != nil {
		t.Fatalf("sign after reopen: %v", err)
	}
	t.Log("signed again after reconnecting")
	if err := c2.Disconnect(ctx); err != nil {
		t.Fatalf("disconnect: %v", err)
	}
}
