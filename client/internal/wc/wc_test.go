package wc

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lomaster1/wssh/shared/account"
	"github.com/lomaster1/wssh/shared/chains/evm"
)

func testCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestEnvelopeRoundTrip(t *testing.T) {
	key, _ := newKey()
	enc, err := seal(key, []byte(`{"id":1}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := open(key, enc)
	if err != nil || string(pt) != `{"id":1}` {
		t.Fatalf("open = %q, %v", pt, err)
	}
	other, _ := newKey()
	if _, err := open(other, enc); err == nil {
		t.Fatal("opened with the wrong key")
	}
	raw, _ := base64.StdEncoding.DecodeString(enc)
	raw[len(raw)-1] ^= 1
	if _, err := open(key, base64.StdEncoding.EncodeToString(raw)); err == nil {
		t.Fatal("opened a tampered envelope")
	}
	raw[0] = 2
	if _, err := open(key, base64.StdEncoding.EncodeToString(raw)); err == nil {
		t.Fatal("opened envelope type 2")
	}
	for _, bad := range []string{"", "!!", base64.StdEncoding.EncodeToString([]byte{0, 1, 2})} {
		if _, err := open(key, bad); err == nil {
			t.Fatalf("opened %q", bad)
		}
	}
}

func TestDeriveSymKeySymmetric(t *testing.T) {
	a, _ := newX25519()
	b, _ := newX25519()
	ka, err := deriveSymKey(a, hex.EncodeToString(b.PublicKey().Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := deriveSymKey(b, hex.EncodeToString(a.PublicKey().Bytes()))
	if !bytes.Equal(ka, kb) || len(ka) != 32 {
		t.Fatal("sides derived different keys")
	}
	for _, bad := range []string{"", "zz", strings.Repeat("00", 31)} {
		if _, err := deriveSymKey(a, bad); err == nil {
			t.Fatalf("accepted peer key %q", bad)
		}
	}
}

func TestJWTVerifies(t *testing.T) {
	seed := bytes.Repeat([]byte{0x44}, 32)
	jwt, err := relayJWT(ed25519.NewKeyFromSeed(seed), "sub", DefaultRelayURL, time.Unix(1700000000, 0), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkJWT(jwt); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(jwt, "eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9.") {
		t.Fatalf("header: %s", jwt)
	}
}

func TestBase58(t *testing.T) {
	for in, want := range map[string]string{"": "", "\x00": "1", "\x00\x00\x01": "112", "hello world": "StV1DL6CwTryKyV"} {
		if got := base58([]byte(in)); got != want {
			t.Errorf("base58(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPairingURI(t *testing.T) {
	key := bytes.Repeat([]byte{0x33}, 32)
	got := pairingURI(key, 1700000300)
	want := "wc:" + topicOf(key) + "@2?expiryTimestamp=1700000300&relay-protocol=irn&symKey=" + hex.EncodeToString(key)
	if got != want {
		t.Fatalf("got %s\nwant %s", got, want)
	}
}

// TestVectors checks the implementation against values produced by the
// official JS packages (testdata/gen/gen.mjs).
func TestVectors(t *testing.T) {
	data, err := os.ReadFile("testdata/vectors.json")
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("testdata/vectors.json not generated yet (see testdata/gen/gen.mjs)")
	}
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		X25519   struct{ PrivA, PubA, PrivB, PubB, SymKey, Topic string }
		Envelope struct{ SymKey, IV, Message, SenderPublicKey, Type0, Type1 string }
		URI      struct {
			SymKey          string
			ExpiryTimestamp int64
			URI             string
		}
		JWT struct {
			Seed, Sub, Aud string
			TTL, Iat       int64
			JWT            string
		}
	}
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	privA, err := ecdhX25519Private(unhex(v.X25519.PrivA))
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(privA.PublicKey().Bytes()); got != v.X25519.PubA {
		t.Errorf("pubA = %s, want %s", got, v.X25519.PubA)
	}
	sym, err := deriveSymKey(privA, v.X25519.PubB)
	if err != nil || hex.EncodeToString(sym) != v.X25519.SymKey {
		t.Errorf("symKey = %x (%v), want %s", sym, err, v.X25519.SymKey)
	}
	if got := topicOf(sym); got != v.X25519.Topic {
		t.Errorf("topic = %s, want %s", got, v.X25519.Topic)
	}

	ekey := unhex(v.Envelope.SymKey)
	got, err := seal(ekey, []byte(v.Envelope.Message), unhex(v.Envelope.IV))
	if err != nil || got != v.Envelope.Type0 {
		t.Errorf("type 0 envelope = %s, want %s", got, v.Envelope.Type0)
	}
	for name, enc := range map[string]string{"type 0": v.Envelope.Type0, "type 1": v.Envelope.Type1} {
		pt, err := open(ekey, enc)
		if err != nil || string(pt) != v.Envelope.Message {
			t.Errorf("open %s = %q, %v", name, pt, err)
		}
	}

	if got := pairingURI(unhex(v.URI.SymKey), v.URI.ExpiryTimestamp); !sameURI(got, v.URI.URI) {
		t.Errorf("URI = %s, want %s", got, v.URI.URI)
	}

	jwt, err := relayJWT(ed25519.NewKeyFromSeed(unhex(v.JWT.Seed)), v.JWT.Sub, v.JWT.Aud,
		time.Unix(v.JWT.Iat, 0), time.Duration(v.JWT.TTL)*time.Second)
	if err != nil || jwt != v.JWT.JWT {
		t.Errorf("JWT = %s, want %s", jwt, v.JWT.JWT)
	}
}

// sameURI compares wc: URIs ignoring the order of query parameters.
func sameURI(a, b string) bool {
	split := func(s string) (string, map[string]bool) {
		head, q, _ := strings.Cut(s, "?")
		m := map[string]bool{}
		for _, kv := range strings.Split(q, "&") {
			m[kv] = true
		}
		return head, m
	}
	ha, qa := split(a)
	hb, qb := split(b)
	if ha != hb || len(qa) != len(qb) {
		return false
	}
	for k := range qa {
		if !qb[k] {
			return false
		}
	}
	return true
}

func testOpts(f *fakeRelay, updates *[]*Session) Options {
	return Options{ProjectID: "test-project", RelayURL: f.URL(), OnUpdate: func(s *Session) { *updates = append(*updates, s) }}
}

// pairWith runs Pair with the fake wallet scanning the URI.
func pairWith(t *testing.T, ctx context.Context, f *fakeRelay, w *fakeWallet, opts Options) (*Client, error) {
	errc := make(chan error, 1)
	c, err := Pair(ctx, opts, func(uri string) {
		go func() { errc <- w.connect(ctx, uri) }()
	})
	if werr := <-errc; werr != nil && err == nil {
		t.Fatalf("wallet: %v", werr)
	}
	return c, err
}

func TestPairSignReopenDelete(t *testing.T) {
	ctx := testCtx(t)
	f := newFakeRelay(t)
	w := newFakeWallet(t, f)
	var updates []*Session
	opts := testOpts(f, &updates)

	c, err := pairWith(t, ctx, f, w, opts)
	if err != nil {
		t.Fatal(err)
	}
	p := w.proposal
	if ns := p.OptionalNamespaces["eip155"]; len(ns.Chains) != 1 || ns.Chains[0] != "eip155:1" || ns.Methods[0] != "personal_sign" {
		t.Errorf("proposal namespaces: %+v", p.OptionalNamespaces)
	}
	if len(p.RequiredNamespaces) != 0 || p.Proposer.Metadata.Name != "wssh" || p.Relays[0].Protocol != "irn" {
		t.Errorf("proposal: %+v", p)
	}
	s := c.Session()
	accts := s.ParsedAccounts()
	want := account.ID{Namespace: "eip155", Account: "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"}
	if len(accts) != 1 || accts[0].ID != want || accts[0].ChainID != "eip155:1" || s.Peer.Name != "Fake Wallet" {
		t.Fatalf("session: %+v %+v", s, accts)
	}
	select { // the dApp acknowledged the settlement
	case m := <-w.requests:
		if string(m.Result) != "true" {
			t.Errorf("settle ack: %+v", m)
		}
	case <-ctx.Done():
		t.Fatal("no settle ack")
	}

	msg := []byte("wssh login v1\nline two")
	sig, err := c.PersonalSign(ctx, accts[0].ChainID, accts[0].Address, msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := evm.Verify(msg, strings.ToLower(sig), want.Account); err != nil {
		t.Fatalf("signature does not verify: %v", err)
	}
	m := <-w.requests
	if !strings.Contains(string(m.Params), `"chainId":"eip155:1"`) || !strings.Contains(string(m.Params), `"0x`+hex.EncodeToString(msg)+`"`) {
		t.Errorf("request params: %s", m.Params)
	}
	_ = c.Close()

	// Persist, reopen, sign again.
	path := filepath.Join(t.TempDir(), "session.json")
	if err := SaveSession(path, s); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadSession(path)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := Open(ctx, opts, loaded)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if _, err := c2.PersonalSign(ctx, accts[0].ChainID, accts[0].Address, msg); err != nil {
		t.Fatalf("sign after reopen: %v", err)
	}
	<-w.requests

	// The wallet disconnects while a request is pending.
	w.declined = true
	if err := w.deleteSession(ctx); err != nil {
		t.Fatal(err)
	}
	_, err = c2.PersonalSign(ctx, accts[0].ChainID, accts[0].Address, msg)
	if !errors.Is(err, ErrSessionEnded) {
		t.Fatalf("after wallet delete: %v", err)
	}
	if len(updates) == 0 || updates[len(updates)-1] != nil {
		t.Fatalf("OnUpdate(nil) not called: %v", updates)
	}
}

func TestSignDeclined(t *testing.T) {
	ctx := testCtx(t)
	f := newFakeRelay(t)
	w := newFakeWallet(t, f)
	w.declined = true
	var updates []*Session
	c, err := pairWith(t, ctx, f, w, testOpts(f, &updates))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	a := c.Session().ParsedAccounts()[0]
	_, err = c.PersonalSign(ctx, a.ChainID, a.Address, []byte("x"))
	if err == nil || !strings.Contains(err.Error(), "declined: User rejected.") {
		t.Fatalf("err = %v", err)
	}
}

func TestPairRejected(t *testing.T) {
	ctx := testCtx(t)
	f := newFakeRelay(t)
	w := newFakeWallet(t, f)
	w.reject = true
	var updates []*Session
	_, err := pairWith(t, ctx, f, w, testOpts(f, &updates))
	if err == nil || !strings.Contains(err.Error(), "rejected the connection") {
		t.Fatalf("err = %v", err)
	}
}

func TestPairNoAccounts(t *testing.T) {
	ctx := testCtx(t)
	f := newFakeRelay(t)
	w := newFakeWallet(t, f)
	w.accounts = nil
	var updates []*Session
	_, err := pairWith(t, ctx, f, w, testOpts(f, &updates))
	if err == nil || !strings.Contains(err.Error(), "without any Ethereum account") {
		t.Fatalf("err = %v", err)
	}
}

func TestBadProjectID(t *testing.T) {
	f := newFakeRelay(t)
	_, err := Pair(testCtx(t), Options{ProjectID: "nope", RelayURL: f.URL()}, func(string) {})
	if err == nil || !strings.Contains(err.Error(), "check project_id") {
		t.Fatalf("err = %v", err)
	}
	if _, err := Pair(testCtx(t), Options{}, func(string) {}); err == nil || !strings.Contains(err.Error(), "cloud.reown.com") {
		t.Fatalf("no project id: %v", err)
	}
}

func TestOpenRejectsBadSessions(t *testing.T) {
	f := newFakeRelay(t)
	key := bytes.Repeat([]byte{1}, 32)
	good := Session{Topic: topicOf(key), SymKey: hex.EncodeToString(key), RelayKey: hex.EncodeToString(key),
		Expiry: time.Now().Add(time.Hour).Unix()}
	opts := Options{ProjectID: "test-project", RelayURL: f.URL()}
	expired := good
	expired.Expiry = time.Now().Unix()
	if _, err := Open(testCtx(t), opts, &expired); !errors.Is(err, ErrSessionEnded) {
		t.Errorf("expired: %v", err)
	}
	wrongTopic := good
	wrongTopic.Topic = strings.Repeat("0", 64)
	if _, err := Open(testCtx(t), opts, &wrongTopic); err == nil {
		t.Error("accepted a topic that does not match the key")
	}
	c, err := Open(testCtx(t), opts, &good)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
}

func TestParsedAccounts(t *testing.T) {
	s := Session{Accounts: []string{
		"eip155:1:0xF39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
		"eip155:137:0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266", // same address, other chain
		"solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp:abc",
		"eip155:1:0x1234",
		"garbage",
	}}
	got := s.ParsedAccounts()
	if len(got) != 1 || got[0].ChainID != "eip155:1" || got[0].Address != "0xF39Fd6e51aad88F6F4ce6aB8827279cffFb92266" {
		t.Fatalf("got %+v", got)
	}
}

func TestSessionFilePermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session.json")
	if _, err := LoadSession(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing: %v", err)
	}
	if err := SaveSession(path, &Session{Topic: "t"}); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(path)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", fi.Mode().Perm())
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSession(path); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("0644: %v", err)
	}
	link := filepath.Join(t.TempDir(), "link.json")
	_ = os.Chmod(path, 0o600)
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSession(link); err == nil {
		t.Fatal("followed a symlink")
	}
}

func TestPrintQR(t *testing.T) {
	var b bytes.Buffer
	PrintQR(&b, "wc:"+strings.Repeat("ab", 32)+"@2?relay-protocol=irn")
	if lines := strings.Count(b.String(), "\n"); lines < 15 {
		t.Fatalf("QR has %d lines", lines)
	}
}
