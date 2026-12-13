package wc

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	"github.com/lomaster1/wssh/shared/chains/evm"
	"github.com/lomaster1/wssh/shared/chains/solana"
)

// fakeRelay is an in-memory relay: topics, a mailbox per topic (delivered
// on subscribe, like the real relay) and JWT checks on connect.
type fakeRelay struct {
	t   *testing.T
	srv *httptest.Server

	mu      sync.Mutex
	subs    map[string][]*fakeConn
	mailbox map[string][]string
	tags    []int
}

type fakeConn struct {
	ws *websocket.Conn
	mu sync.Mutex
}

func (c *fakeConn) send(v any) {
	b, _ := json.Marshal(v)
	c.mu.Lock()
	defer c.mu.Unlock()
	_ = c.ws.Write(context.Background(), websocket.MessageText, b)
}

func newFakeRelay(t *testing.T) *fakeRelay {
	f := &fakeRelay{t: t, subs: map[string][]*fakeConn{}, mailbox: map[string][]string{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeRelay) URL() string { return "ws" + strings.TrimPrefix(f.srv.URL, "http") }

func (f *fakeRelay) handle(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("projectId") != "test-project" {
		http.Error(w, "bad project", http.StatusUnauthorized)
		return
	}
	if err := checkJWT(r.URL.Query().Get("auth")); err != nil {
		f.t.Errorf("relay auth: %v", err)
		http.Error(w, "bad auth", http.StatusUnauthorized)
		return
	}
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	c := &fakeConn{ws: ws}
	for {
		_, data, err := ws.Read(context.Background())
		if err != nil {
			return
		}
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Topic   string `json:"topic"`
				Message string `json:"message"`
				Tag     int    `json:"tag"`
			} `json:"params"`
		}
		if json.Unmarshal(data, &req) != nil || req.Method == "" {
			continue // acks
		}
		var id int64
		if err := json.Unmarshal(req.ID, &id); err != nil || id < 1_000_000_000_000_000 {
			f.t.Errorf("relay: request id %s is not a payload id", req.ID)
		}
		var result any = true
		switch req.Method {
		case "irn_subscribe":
			f.mu.Lock()
			f.subs[req.Params.Topic] = append(f.subs[req.Params.Topic], c)
			pending := append([]string(nil), f.mailbox[req.Params.Topic]...)
			f.mu.Unlock()
			result = "sub-" + req.Params.Topic[:8]
			c.send(map[string]any{"id": req.ID, "jsonrpc": "2.0", "result": result})
			for _, m := range pending {
				c.send(subscription(req.Params.Topic, m))
			}
			continue
		case "irn_publish":
			f.mu.Lock()
			f.tags = append(f.tags, req.Params.Tag)
			f.mailbox[req.Params.Topic] = append(f.mailbox[req.Params.Topic], req.Params.Message)
			var to []*fakeConn
			for _, s := range f.subs[req.Params.Topic] {
				if s != c {
					to = append(to, s)
				}
			}
			f.mu.Unlock()
			for _, s := range to {
				s.send(subscription(req.Params.Topic, req.Params.Message))
			}
		}
		c.send(map[string]any{"id": req.ID, "jsonrpc": "2.0", "result": result})
	}
}

func subscription(topic, msg string) map[string]any {
	return map[string]any{"id": payloadID(), "jsonrpc": "2.0", "method": "irn_subscription",
		"params": map[string]any{"id": "sub", "data": map[string]any{"topic": topic, "message": msg, "publishedAt": 1, "tag": 0}}}
}

// checkJWT verifies the relay JWT's EdDSA signature against its did:key.
func checkJWT(jwt string) error {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return errors.New("not a JWT")
	}
	claims, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return err
	}
	var c struct {
		Iss string `json:"iss"`
		Aud string `json:"aud"`
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
	}
	if err := json.Unmarshal(claims, &c); err != nil {
		return err
	}
	pub, err := pubFromDIDKey(c.Iss)
	if err != nil {
		return err
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), sig) {
		return errors.New("bad signature")
	}
	if c.Exp <= c.Iat || c.Aud == "" {
		return errors.New("bad claims")
	}
	return nil
}

func pubFromDIDKey(did string) (ed25519.PublicKey, error) {
	s, ok := strings.CutPrefix(did, "did:key:z")
	if !ok {
		return nil, errors.New("not a base58 did:key")
	}
	n := new(big.Int)
	for _, ch := range s {
		i := strings.IndexRune(base58Alphabet, ch)
		if i < 0 {
			return nil, errors.New("bad base58")
		}
		n.Mul(n, big.NewInt(58)).Add(n, big.NewInt(int64(i)))
	}
	b := n.Bytes()
	if len(b) != 34 || b[0] != 0xed || b[1] != 0x01 {
		return nil, errors.New("not an ed25519 did:key")
	}
	return ed25519.PublicKey(b[2:]), nil
}

// fakeWallet answers a pairing URI like a mobile wallet.
type fakeWallet struct {
	t        *testing.T
	r        *relay
	key      *secp256k1.PrivateKey
	solKey   ed25519.PrivateKey
	accounts []string
	reject   bool // reject the proposal
	declined bool // decline sign requests

	sessTopic string
	sessKey   []byte
	proposal  proposeParams
	requests  chan rpc
}

func newFakeWallet(t *testing.T, f *fakeRelay) *fakeWallet {
	seed := make([]byte, 32)
	seed[0] = 7
	return newFakeWalletAt(t, f.URL(), "test-project", seed)
}

// newFakeWalletAt connects the fake wallet to any relay (the live test uses
// the public one).
func newFakeWalletAt(t *testing.T, relayURL, projectID string, seed []byte) *fakeWallet {
	r, err := dialRelay(context.Background(), relayURL, projectID, ed25519.NewKeyFromSeed(seed))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	k, _ := hex.DecodeString("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80")
	key := secp256k1.PrivKeyFromBytes(k)
	return &fakeWallet{t: t, r: r, key: key, solKey: fakeSolanaKey, requests: make(chan rpc, 8),
		accounts: []string{"eip155:1:0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"}}
}

// fakeSolanaKey is the fake wallet's Solana key.
var fakeSolanaKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, 32))

// withSolana adds the Solana account to the wallet's approval.
func (w *fakeWallet) withSolana() *fakeWallet {
	w.accounts = append(w.accounts, SolanaChainMainnet+":"+solana.Address(w.solKey))
	return w
}

func (w *fakeWallet) client() *Client { return &Client{r: w.r} }

// connect scans the URI and approves (or rejects) the proposal.
func (w *fakeWallet) connect(ctx context.Context, uri string) error {
	u, err := url.Parse(strings.Replace(uri, "wc:", "wc://", 1))
	if err != nil {
		return err
	}
	pairKey, err := hex.DecodeString(u.Query().Get("symKey"))
	if err != nil {
		return err
	}
	if u.User == nil || u.Host != "2" {
		w.t.Fatalf("URI %q is not wc:<topic>@2?…", uri)
	}
	pairTopic := u.User.Username()
	if pairTopic != topicOf(pairKey) {
		w.t.Errorf("URI topic %s is not sha256(symKey)", pairTopic)
	}
	c := w.client()
	if _, err := w.r.subscribe(ctx, pairTopic); err != nil {
		return err
	}
	_, m, err := c.next(ctx, map[string][]byte{pairTopic: pairKey})
	if err != nil {
		return err
	}
	if m.Method != "wc_sessionPropose" {
		w.t.Fatalf("first pairing message is %q", m.Method)
	}
	if err := json.Unmarshal(m.Params, &w.proposal); err != nil {
		return err
	}
	if w.reject {
		return c.send(ctx, pairTopic, pairKey, rpc{ID: m.ID, Error: &rpcError{Code: 5000, Message: "User rejected."}}, tagTTL{1120, 300}, false)
	}
	self, err := newX25519()
	if err != nil {
		return err
	}
	res, _ := json.Marshal(map[string]any{"relay": map[string]string{"protocol": "irn"}, "responderPublicKey": hex.EncodeToString(self.PublicKey().Bytes())})
	if err := c.send(ctx, pairTopic, pairKey, rpc{ID: m.ID, Result: res}, responseTags["wc_sessionPropose"], false); err != nil {
		return err
	}
	if w.sessKey, err = deriveSymKey(self, w.proposal.Proposer.PublicKey); err != nil {
		return err
	}
	w.sessTopic = topicOf(w.sessKey)
	if _, err := w.r.subscribe(ctx, w.sessTopic); err != nil {
		return err
	}
	approved := map[string]namespace{}
	for _, a := range w.accounts {
		ns, _, _ := strings.Cut(a, ":")
		n := approved[ns]
		n.Accounts = append(n.Accounts, a)
		n.Methods = map[string][]string{"eip155": {"personal_sign"}, "solana": {"solana_signMessage"}}[ns]
		n.Events = []string{}
		approved[ns] = n
	}
	settle, _ := json.Marshal(settleParams{
		Namespaces: approved,
		Controller: peer{PublicKey: hex.EncodeToString(self.PublicKey().Bytes()), Metadata: Metadata{Name: "Fake Wallet"}},
		Expiry:     time.Now().Add(7 * 24 * time.Hour).Unix(),
	})
	if err := c.send(ctx, w.sessTopic, w.sessKey, rpc{ID: payloadID(), Method: "wc_sessionSettle", Params: settle}, tagTTL{1102, 300}, false); err != nil {
		return err
	}
	go w.serve()
	return nil
}

// serve answers personal_sign and solana_signMessage requests on the
// session topic.
func (w *fakeWallet) serve() {
	c := w.client()
	ctx := context.Background()
	for {
		_, m, err := c.next(ctx, map[string][]byte{w.sessTopic: w.sessKey})
		if err != nil {
			return
		}
		if m.Method != "wc_sessionRequest" {
			if m.Method == "" {
				w.requests <- m // settle ack and the like
			}
			continue
		}
		w.requests <- m
		var p struct {
			Request struct {
				Method string          `json:"method"`
				Params json.RawMessage `json:"params"`
			} `json:"request"`
			ChainID string `json:"chainId"`
		}
		_ = json.Unmarshal(m.Params, &p)
		var res []byte
		switch p.Request.Method {
		case "personal_sign":
			var params []string
			if json.Unmarshal(p.Request.Params, &params) == nil && len(params) == 2 {
				msg, _ := hex.DecodeString(strings.TrimPrefix(params[0], "0x"))
				res, _ = json.Marshal(evm.SignPersonal(w.key, msg))
			}
		case "solana_signMessage":
			var params struct{ Message, Pubkey string }
			if json.Unmarshal(p.Request.Params, &params) == nil && params.Pubkey == solana.Address(w.solKey) {
				msg, err := solana.DecodeBase58(params.Message, 1024)
				if err == nil {
					sig, _ := solana.Sign(w.solKey, msg, solana.FormatRaw)
					res, _ = json.Marshal(map[string]string{"signature": sig})
				}
			}
		}
		if w.declined || res == nil {
			_ = c.send(ctx, w.sessTopic, w.sessKey, rpc{ID: m.ID, Error: &rpcError{Code: 5000, Message: "User rejected."}}, tagTTL{1109, 300}, false)
			continue
		}
		_ = c.send(ctx, w.sessTopic, w.sessKey, rpc{ID: m.ID, Result: res}, tagTTL{1109, 300}, false)
	}
}

// deleteSession ends the session from the wallet side.
func (w *fakeWallet) deleteSession(ctx context.Context) error {
	params, _ := json.Marshal(map[string]any{"code": 6000, "message": "User disconnected."})
	return w.client().send(ctx, w.sessTopic, w.sessKey, rpc{ID: payloadID(), Method: "wc_sessionDelete", Params: params}, tagSessionDelete, false)
}
