package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/lomaster1/wssh/client/internal/bridge"
	"github.com/lomaster1/wssh/client/internal/config"
	"github.com/lomaster1/wssh/shared/account"
	"github.com/lomaster1/wssh/shared/chains/near"
	"github.com/lomaster1/wssh/shared/chains/solana"
	"github.com/lomaster1/wssh/shared/proto"
)

func nearTestKey(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, 32))
}

// fakePage answers the bridge like app.js with a wallet: answer gets the
// request and returns the result to post.
func fakePage(t *testing.T, answer func(bridge.Request) bridge.Result) func(string) error {
	return func(u string) error {
		go func() {
			resp, err := http.Get(u + "request")
			if err != nil {
				t.Error(err)
				return
			}
			var req bridge.Request
			err = json.NewDecoder(resp.Body).Decode(&req)
			resp.Body.Close()
			if err != nil {
				t.Error(err)
				return
			}
			b, _ := json.Marshal(answer(req))
			p, _ := url.Parse(u)
			r, _ := http.NewRequest("POST", u+"result", bytes.NewReader(b))
			r.Header.Set("Origin", "http://"+p.Host)
			r.Header.Set("Content-Type", "application/json")
			if resp, err := http.DefaultClient.Do(r); err == nil {
				resp.Body.Close()
			}
		}()
		return nil
	}
}

// nearWallet signs NEP-413 like a NEAR wallet: base64 signature,
// "ed25519:" key.
func nearWallet(acct string, key ed25519.PrivateKey) func(bridge.Request) bridge.Result {
	return func(req bridge.Request) bridge.Result {
		var n [32]byte
		hex.Decode(n[:], []byte(req.Nonce))
		h := near.Hash([]byte(req.Message), n, req.Recipient)
		return bridge.Result{Namespace: "near", Account: acct,
			Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(key, h[:])), PublicKey: "ed25519:" + near.PublicKey(key)}
	}
}

func loginMessage(t *testing.T) []byte {
	m := proto.Message{Flow: proto.FlowClient, Server: "prod-1", Host: "SHA256:2fl1x8+ACfUB2UA3eV5mXLJY5Wr04K93N7nH6iN4OoY",
		User: "deploy", TS: time.Now().UTC().Unix(), Nonce: strings.Repeat("3f", 32)}
	b, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func testApp() (*app, *bytes.Buffer) {
	var buf bytes.Buffer
	return &app{stdout: io.Discard, stderr: &buf}, &buf
}

func ctx10s(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestBrowserNEARLogin(t *testing.T) {
	key := nearTestKey(3)
	var seen bridge.Request
	w := &browserWallet{status: io.Discard, open: fakePage(t, func(r bridge.Request) bridge.Result {
		seen = r
		return nearWallet("alice.near", key)(r)
	})}
	a, out := testApp()
	msg := loginMessage(t)
	got, sig, k, err := a.signChecked(ctx10s(t), w, account.ID{}, msg)
	if err != nil {
		t.Fatal(err)
	}
	if got != (account.ID{Namespace: "near", Account: "alice.near"}) || k != near.PublicKey(key) {
		t.Fatalf("got %v key %s", got, k)
	}
	if seen.Recipient != "wssh:prod-1" || seen.Nonce != strings.Repeat("3f", 32) || seen.Message != string(msg) ||
		len(seen.Chains) != 2 || seen.Account != "" || seen.Mode != bridge.ModeSign {
		t.Fatalf("request %+v", seen)
	}
	if _, err := solana.ParseSignature(sig); err != nil {
		t.Fatalf("token signature %q is not base58: %v", sig, err)
	}
	if !strings.Contains(out.String(), "with key ed25519:"+near.PublicKey(key)) {
		t.Errorf("key not shown: %s", out)
	}
	// The token carries the key in extra and parses.
	tok := proto.Token{Namespace: got.Namespace, Account: got.Account, Server: "prod-1", TS: 1, Nonce: strings.Repeat("3f", 32), Signature: sig, Extra: k}.String()
	if _, err := proto.ParseToken(tok); err != nil {
		t.Fatal(err)
	}
}

func TestBrowserRejects(t *testing.T) {
	key, other := nearTestKey(3), nearTestKey(4)
	alice := account.ID{Namespace: "near", Account: "alice.near"}
	cases := []struct {
		name   string
		hint   account.ID
		answer func(bridge.Request) bridge.Result
		want   string
	}{
		{"other account than asked", alice, nearWallet("bob.near", key), "not near:alice.near"},
		{"reported key did not sign", account.ID{}, func(r bridge.Request) bridge.Result {
			res := nearWallet("alice.near", key)(r)
			res.PublicKey = "ed25519:" + near.PublicKey(other)
			return res
		}, "does not verify"},
		{"signed for another server", account.ID{}, func(r bridge.Request) bridge.Result {
			r.Recipient = "wssh:prod-2"
			return nearWallet("alice.near", key)(r)
		}, "does not verify"},
		{"bad account", account.ID{}, nearWallet("Alice.near", key), "invalid account"},
		{"namespace not offered", alice, func(bridge.Request) bridge.Result {
			return bridge.Result{Namespace: "eip155", Account: "0x9b2055d370f73ec7d8a03e965129118dc8f5bf83", Signature: "0x00"}
		}, "namespace"},
		{"no key", account.ID{}, func(r bridge.Request) bridge.Result {
			res := nearWallet("alice.near", key)(r)
			res.PublicKey = ""
			return res
		}, "no valid ed25519 public key"},
		{"cancelled", account.ID{}, func(bridge.Request) bridge.Result {
			return bridge.Result{Error: "cancelled by the user"}
		}, "cancelled"},
	}
	for _, c := range cases {
		w := &browserWallet{status: io.Discard, open: fakePage(t, c.answer)}
		a, _ := testApp()
		if _, _, _, err := a.signChecked(ctx10s(t), w, c.hint, loginMessage(t)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
}

func TestBrowserSolana(t *testing.T) {
	key := nearTestKey(5)
	addr := solana.Address(key)
	w := &browserWallet{status: io.Discard, open: fakePage(t, func(r bridge.Request) bridge.Result {
		if len(r.Chains) != 1 || r.Chains[0] != "solana" || r.Account != "solana:"+addr {
			t.Errorf("request %+v", r)
		}
		sig, _ := solana.Sign(key, []byte(r.Message), solana.FormatOffchainV0)
		raw, _ := solana.ParseSignature(sig)
		return bridge.Result{Namespace: "solana", Account: addr, Signature: base64.StdEncoding.EncodeToString(raw)}
	})}
	a, _ := testApp()
	id := account.ID{Namespace: "solana", Account: addr}
	got, _, k, err := a.signChecked(ctx10s(t), w, id, loginMessage(t))
	if err != nil || got != id || k != "" {
		t.Fatalf("%v %q %v", got, k, err)
	}
}

func TestBrowserIdentify(t *testing.T) {
	key := nearTestKey(3)
	var seen bridge.Request
	w := &browserWallet{status: io.Discard, open: fakePage(t, func(r bridge.Request) bridge.Result {
		seen = r
		return nearWallet("alice.near", key)(r)
	})}
	addr, err := w.Identify(ctx10s(t), account.ID{})
	if err != nil {
		t.Fatal(err)
	}
	if addr.String() != "near:alice.near ed25519:"+near.PublicKey(key) {
		t.Fatalf("address %s", addr)
	}
	// The identify message is no login message, and not for a wssh: recipient.
	if seen.Mode != bridge.ModeIdentify || seen.Recipient != identifyRecipient || strings.HasPrefix(seen.Recipient, "wssh:") {
		t.Fatalf("request %+v", seen)
	}
	if _, err := proto.ParseMessage([]byte(seen.Message)); err == nil {
		t.Fatal("the identify message parses as a login message")
	}

	// A wallet that reports a key it did not sign with is refused.
	w.open = fakePage(t, func(r bridge.Request) bridge.Result {
		res := nearWallet("alice.near", key)(r)
		res.PublicKey = "ed25519:" + near.PublicKey(nearTestKey(9))
		return res
	})
	if _, err := w.Identify(ctx10s(t), account.ID{}); err == nil {
		t.Fatal("identify with a wrong key accepted")
	}

	// Solana needs no signature to identify.
	sk := nearTestKey(6)
	w.open = fakePage(t, func(r bridge.Request) bridge.Result {
		return bridge.Result{Namespace: "solana", Account: solana.Address(sk)}
	})
	if addr, err := w.Identify(ctx10s(t), account.ID{}); err != nil || addr.String() != "solana:"+solana.Address(sk) {
		t.Fatalf("solana: %s %v", addr, err)
	}
}

func TestWalletKind(t *testing.T) {
	nearAcct := "near:alice.near"
	sol := "solana:AKnL4NNf3DGWZJS6cPknBuEGnVsV4A4m5tgebLHaRSZ9"
	for _, c := range []struct {
		flag, acct, cfgWallet, def, want string
	}{
		{"", "", "", "", config.WalletConnect},
		{"", nearAcct, "", "", config.Browser},
		{"", "", "", nearAcct, config.Browser},
		{"", sol, "", "", config.WalletConnect},
		{"", "", config.Browser, "", config.Browser},
		{config.WalletConnect, nearAcct, config.Browser, "", config.WalletConnect},
		{"", nearAcct, config.WalletConnect, "", config.WalletConnect},
	} {
		g := globalFlags{wallet: c.flag, account: c.acct}
		if got := walletKind(g, &config.Config{Wallet: c.cfgWallet, DefaultAccount: c.def}); got != c.want {
			t.Errorf("%+v: %s", c, got)
		}
	}
}

func TestBrowserAccount(t *testing.T) {
	if id, err := browserAccount("", ""); err != nil || id != (account.ID{}) {
		t.Fatalf("no hint: %v %v", id, err)
	}
	if id, err := browserAccount("", "near:alice.near"); err != nil || id.Account != "alice.near" {
		t.Fatalf("default: %v %v", id, err)
	}
	if _, err := browserAccount("eip155:0x9b2055d370f73ec7d8a03e965129118dc8f5bf83", ""); err == nil {
		t.Fatal("eip155 in the browser accepted")
	}
	if _, err := browserAccount("near:Alice", ""); err == nil {
		t.Fatal("bad NEAR account accepted")
	}
}

func TestParseGlobalWallet(t *testing.T) {
	g, rest, err := parseGlobal([]string{"--wallet", "browser", "host"})
	if err != nil || g.wallet != config.Browser || len(rest) != 1 {
		t.Fatalf("%+v %v %v", g, rest, err)
	}
	if _, _, err := parseGlobal([]string{"--wallet=metamask", "host"}); err == nil {
		t.Fatal("unknown wallet accepted")
	}
}

func TestNormalizeNEAR(t *testing.T) {
	raw := bytes.Repeat([]byte{0x5a}, 64)
	want := solana.EncodeBase58(raw)
	for _, in := range []string{base64.StdEncoding.EncodeToString(raw), want, " " + want + "\n"} {
		if got, err := normalizeSignature("near", in); err != nil || got != want {
			t.Errorf("normalizeSignature(%q) = %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"", base64.StdEncoding.EncodeToString(raw[:63]), hex.EncodeToString(raw)} {
		if _, err := normalizeSignature("near", in); err == nil {
			t.Errorf("accepted %q", in)
		}
	}
	k := near.PublicKey(nearTestKey(3))
	for _, in := range []string{"ed25519:" + k, k} {
		if got, err := normalizeNEARKey(in); err != nil || got != k {
			t.Errorf("key %q: %q %v", in, got, err)
		}
	}
	for _, in := range []string{"", "ed25519:", "secp256k1:" + k, "ed25519:" + strings.Repeat("1", 32)} {
		if _, err := normalizeNEARKey(in); err == nil {
			t.Errorf("key %q accepted", in)
		}
	}
}
