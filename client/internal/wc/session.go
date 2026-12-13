package wc

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lomaster1/wssh/shared/account"
)

// tagTTL is the relay tag and lifetime (seconds) of one message kind
// (@walletconnect/sign-client constants).
type tagTTL struct{ tag, ttl int }

var (
	tagSessionPropose = tagTTL{1100, 300}
	tagSessionRequest = tagTTL{1108, 300}
	tagSessionDelete  = tagTTL{1112, 86400}
	// responseTags are the tags for answering a peer's request.
	responseTags = map[string]tagTTL{
		"wc_sessionPropose": {1101, 300},
		"wc_sessionSettle":  {1103, 300},
		"wc_sessionUpdate":  {1105, 86400},
		"wc_sessionExtend":  {1107, 86400},
		"wc_sessionRequest": {1109, 300},
		"wc_sessionEvent":   {1111, 300},
		"wc_sessionDelete":  {1113, 86400},
		"wc_sessionPing":    {1115, 30},
		"wc_pairingDelete":  {1001, 86400},
		"wc_pairingPing":    {1003, 30},
	}
)

// ProposalTTL is how long a pairing QR code stays valid.
const ProposalTTL = 5 * time.Minute

// ErrSessionEnded means the wallet disconnected or the session expired.
var ErrSessionEnded = errors.New("the wallet session has ended; run: wssh pair")

// Metadata describes an app to the peer.
type Metadata struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	URL         string   `json:"url"`
	Icons       []string `json:"icons"`
}

// DefaultMetadata is what the wallet shows when pairing.
var DefaultMetadata = Metadata{
	Name:        "wssh",
	Description: "SSH login confirmed by your wallet",
	URL:         "https://github.com/lomaster1/wssh",
	Icons:       []string{},
}

// Session is what survives between runs (session.json).
type Session struct {
	Topic    string   `json:"topic"`
	SymKey   string   `json:"symKey"`   // hex
	RelayKey string   `json:"relayKey"` // hex ed25519 seed of our relay identity
	Expiry   int64    `json:"expiry"`   // unix seconds
	Accounts []string `json:"accounts"` // CAIP-10: eip155:<chain>:<address>, solana:<chain>:<pubkey>
	Peer     Metadata `json:"peer"`
}

// Options configure a connection.
type Options struct {
	ProjectID string
	RelayURL  string // DefaultRelayURL when empty
	Metadata  Metadata
	// OnUpdate is called when the wallet changes or ends the session (nil
	// session); the caller persists it.
	OnUpdate func(*Session)
	Now      func() time.Time
}

func (o *Options) fill() error {
	if o.ProjectID == "" {
		return errors.New("WalletConnect needs a project ID: get one at https://cloud.reown.com and set project_id in ~/.config/wssh/config.toml (or WSSH_PROJECT_ID)")
	}
	if o.RelayURL == "" {
		o.RelayURL = DefaultRelayURL
	}
	if o.Metadata.Name == "" {
		o.Metadata = DefaultMetadata
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return nil
}

// Client is a live connection for one session.
type Client struct {
	opts   Options
	r      *relay
	sess   *Session
	symKey []byte
}

// rpc is a JSON-RPC message inside an envelope: a request or a response.
type rpc struct {
	ID      int64           `json:"id"`
	JSONRPC string          `json:"jsonrpc"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type namespace struct {
	Chains   []string `json:"chains,omitempty"`
	Methods  []string `json:"methods"`
	Events   []string `json:"events"`
	Accounts []string `json:"accounts,omitempty"`
}

type relayProtocol struct {
	Protocol string `json:"protocol"`
}

type peer struct {
	PublicKey string   `json:"publicKey"`
	Metadata  Metadata `json:"metadata"`
}

type proposeParams struct {
	RequiredNamespaces map[string]namespace `json:"requiredNamespaces"`
	OptionalNamespaces map[string]namespace `json:"optionalNamespaces"`
	Relays             []relayProtocol      `json:"relays"`
	Proposer           peer                 `json:"proposer"`
	PairingTopic       string               `json:"pairingTopic"`
	ExpiryTimestamp    int64                `json:"expiryTimestamp"`
}

type settleParams struct {
	Namespaces map[string]namespace `json:"namespaces"`
	Controller peer                 `json:"controller"`
	Expiry     int64                `json:"expiry"`
}

func sealJSON(symKey []byte, v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return seal(symKey, b, nil)
}

func (c *Client) send(ctx context.Context, topic string, symKey []byte, m rpc, t tagTTL, prompt bool) error {
	m.JSONRPC = "2.0"
	enc, err := sealJSON(symKey, m)
	if err != nil {
		return err
	}
	return c.r.publish(ctx, topic, enc, t, prompt)
}

// respond answers a peer request with result true.
func (c *Client) respond(ctx context.Context, topic string, symKey []byte, req rpc) error {
	t, ok := responseTags[req.Method]
	if !ok {
		t = tagTTL{0, 300}
	}
	return c.send(ctx, topic, symKey, rpc{ID: req.ID, Result: json.RawMessage("true")}, t, false)
}

// next waits for the next decryptable message on one of the topics.
func (c *Client) next(ctx context.Context, keys map[string][]byte) (string, rpc, error) {
	for {
		select {
		case d := <-c.r.incoming:
			key, ok := keys[d.Topic]
			if !ok {
				continue
			}
			pt, err := open(key, d.Message)
			if err != nil {
				continue
			}
			var m rpc
			if json.Unmarshal(pt, &m) != nil {
				continue
			}
			return d.Topic, m, nil
		case <-ctx.Done():
			return "", rpc{}, ctx.Err()
		case <-c.r.done:
			return "", rpc{}, c.r.Err()
		}
	}
}

// Pair proposes a session: show is called with the wc: URI to display, then
// Pair waits for the wallet to approve.
func Pair(ctx context.Context, opts Options, show func(uri string)) (*Client, error) {
	if err := opts.fill(); err != nil {
		return nil, err
	}
	seed, err := newKey()
	if err != nil {
		return nil, err
	}
	r, err := dialRelay(ctx, opts.RelayURL, opts.ProjectID, ed25519.NewKeyFromSeed(seed))
	if err != nil {
		return nil, err
	}
	c := &Client{opts: opts, r: r}
	s, err := c.pair(ctx, seed, show)
	if err != nil {
		_ = r.Close()
		return nil, err
	}
	c.sess = s
	c.symKey, _ = hex.DecodeString(s.SymKey)
	return c, nil
}

func (c *Client) pair(ctx context.Context, seed []byte, show func(string)) (*Session, error) {
	ctx, cancel := context.WithTimeout(ctx, ProposalTTL)
	defer cancel()
	pairKey, err := newKey()
	if err != nil {
		return nil, err
	}
	pairTopic := topicOf(pairKey)
	pairSub, err := c.r.subscribe(ctx, pairTopic)
	if err != nil {
		return nil, err
	}
	self, err := newX25519()
	if err != nil {
		return nil, err
	}
	expiry := c.opts.Now().Add(ProposalTTL).Unix()
	params, _ := json.Marshal(proposeParams{
		RequiredNamespaces: map[string]namespace{},
		OptionalNamespaces: proposedNamespaces,
		Relays:             []relayProtocol{{"irn"}},
		Proposer:           peer{PublicKey: hex.EncodeToString(self.PublicKey().Bytes()), Metadata: c.opts.Metadata},
		PairingTopic:       pairTopic,
		ExpiryTimestamp:    expiry,
	})
	proposeID := payloadID()
	if err := c.send(ctx, pairTopic, pairKey, rpc{ID: proposeID, Method: "wc_sessionPropose", Params: params}, tagSessionPropose, false); err != nil {
		return nil, err
	}
	show(pairingURI(pairKey, expiry))

	keys := map[string][]byte{pairTopic: pairKey}
	var sessKey []byte
	var sessTopic string
	for {
		topic, m, err := c.next(ctx, keys)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				return nil, errors.New("the QR code expired before the wallet connected; run wssh pair again")
			}
			return nil, err
		}
		switch {
		case topic == pairTopic && m.Method == "" && m.ID == proposeID:
			if m.Error != nil {
				return nil, fmt.Errorf("the wallet rejected the connection: %s", m.Error.Message)
			}
			var res struct {
				ResponderPublicKey string `json:"responderPublicKey"`
			}
			if err := json.Unmarshal(m.Result, &res); err != nil {
				return nil, fmt.Errorf("malformed proposal response from the wallet: %w", err)
			}
			if sessKey, err = deriveSymKey(self, res.ResponderPublicKey); err != nil {
				return nil, fmt.Errorf("proposal response from the wallet: %w", err)
			}
			sessTopic = topicOf(sessKey)
			keys[sessTopic] = sessKey
			if _, err := c.r.subscribe(ctx, sessTopic); err != nil {
				return nil, err
			}
		case topic == sessTopic && m.Method == "wc_sessionSettle":
			s, err := settledSession(m.Params, sessTopic, sessKey, seed)
			if err != nil {
				return nil, err
			}
			if err := c.respond(ctx, sessTopic, sessKey, m); err != nil {
				return nil, err
			}
			// The pairing is not reused: a new pairing is a new QR code.
			_ = c.r.unsubscribe(ctx, pairTopic, pairSub)
			return s, nil
		case m.Method != "":
			// Pairing pings and the like.
			_ = c.respond(ctx, topic, keys[topic], m)
		}
	}
}

func settledSession(raw json.RawMessage, topic string, key, seed []byte) (*Session, error) {
	var p settleParams
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("malformed session settlement from the wallet: %w", err)
	}
	accts := sessionAccounts(p.Namespaces)
	if len(accts) == 0 {
		return nil, errors.New("the wallet approved the connection without any Ethereum or Solana account")
	}
	return &Session{
		Topic:    topic,
		SymKey:   hex.EncodeToString(key),
		RelayKey: hex.EncodeToString(seed),
		Expiry:   p.Expiry,
		Accounts: accts,
		Peer:     p.Controller.Metadata,
	}, nil
}

// Open connects to an existing session.
func Open(ctx context.Context, opts Options, s *Session) (*Client, error) {
	if err := opts.fill(); err != nil {
		return nil, err
	}
	if s.Expiry <= opts.Now().Unix()+60 {
		return nil, ErrSessionEnded
	}
	key, err := hex.DecodeString(s.SymKey)
	if err != nil || len(key) != keySize {
		return nil, errors.New("session file: bad symKey")
	}
	seed, err := hex.DecodeString(s.RelayKey)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("session file: bad relayKey")
	}
	if topicOf(key) != s.Topic {
		return nil, errors.New("session file: topic does not match symKey")
	}
	r, err := dialRelay(ctx, opts.RelayURL, opts.ProjectID, ed25519.NewKeyFromSeed(seed))
	if err != nil {
		return nil, err
	}
	c := &Client{opts: opts, r: r, sess: s, symKey: key}
	if _, err := r.subscribe(ctx, s.Topic); err != nil {
		_ = r.Close()
		return nil, err
	}
	return c, nil
}

// Session returns the current session state.
func (c *Client) Session() *Session { return c.sess }

// Close drops the relay connection; the session stays valid.
func (c *Client) Close() error { return c.r.Close() }

// handlePeer processes a request from the wallet on the session topic. It
// returns ErrSessionEnded for wc_sessionDelete.
func (c *Client) handlePeer(ctx context.Context, m rpc) error {
	switch m.Method {
	case "wc_sessionDelete":
		_ = c.respond(ctx, c.sess.Topic, c.symKey, m)
		c.update(nil)
		return ErrSessionEnded
	case "wc_sessionUpdate":
		var p struct {
			Namespaces map[string]namespace `json:"namespaces"`
		}
		if json.Unmarshal(m.Params, &p) == nil {
			if a := sessionAccounts(p.Namespaces); len(a) > 0 {
				s := *c.sess
				s.Accounts = a
				c.update(&s)
			}
		}
	case "wc_sessionExtend":
		var p struct {
			Expiry int64 `json:"expiry"`
		}
		if json.Unmarshal(m.Params, &p) == nil && p.Expiry > c.sess.Expiry {
			s := *c.sess
			s.Expiry = p.Expiry
			c.update(&s)
		}
	case "wc_sessionPing", "wc_sessionEvent", "wc_sessionSettle":
	default:
		// Not a wallet-to-dApp request (for example our own request echoed
		// back from the relay's mailbox): leave it unanswered.
		return nil
	}
	return c.respond(ctx, c.sess.Topic, c.symKey, m)
}

func (c *Client) update(s *Session) {
	if s != nil {
		c.sess = s
	}
	if c.opts.OnUpdate != nil {
		c.opts.OnUpdate(s)
	}
}

// Request sends a wc_sessionRequest and waits for the wallet's answer.
func (c *Client) Request(ctx context.Context, chainID, method string, params any) (json.RawMessage, error) {
	p, err := json.Marshal(params)
	if err != nil {
		return nil, err
	}
	body, _ := json.Marshal(struct {
		Request struct {
			Method          string          `json:"method"`
			Params          json.RawMessage `json:"params"`
			ExpiryTimestamp int64           `json:"expiryTimestamp"`
		} `json:"request"`
		ChainID string `json:"chainId"`
	}{Request: struct {
		Method          string          `json:"method"`
		Params          json.RawMessage `json:"params"`
		ExpiryTimestamp int64           `json:"expiryTimestamp"`
	}{method, p, c.opts.Now().Add(time.Duration(tagSessionRequest.ttl) * time.Second).Unix()}, ChainID: chainID})
	id := payloadID()
	if err := c.send(ctx, c.sess.Topic, c.symKey, rpc{ID: id, Method: "wc_sessionRequest", Params: body}, tagSessionRequest, true); err != nil {
		return nil, err
	}
	keys := map[string][]byte{c.sess.Topic: c.symKey}
	for {
		_, m, err := c.next(ctx, keys)
		if err != nil {
			return nil, err
		}
		if m.Method != "" {
			if err := c.handlePeer(ctx, m); errors.Is(err, ErrSessionEnded) {
				return nil, err
			}
			continue
		}
		if m.ID != id {
			continue
		}
		if m.Error != nil {
			return nil, fmt.Errorf("the wallet declined: %s", m.Error.Message)
		}
		return m.Result, nil
	}
}

// SolanaChainMainnet is the CAIP-2 id of Solana mainnet (first 32 characters
// of the genesis hash, namespaces.chainagnostic.org/solana/caip2). Messages
// are signed off-chain, so the chain only routes the request.
const SolanaChainMainnet = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"

// proposedNamespaces is what wssh asks the wallet for: optional, so a wallet
// approves whichever of the two it supports.
var proposedNamespaces = map[string]namespace{
	account.NamespaceEIP155: {Chains: []string{"eip155:1"}, Methods: []string{"personal_sign"}, Events: []string{}},
	account.NamespaceSolana: {Chains: []string{SolanaChainMainnet}, Methods: []string{"solana_signMessage"}, Events: []string{}},
}

// sessionAccounts collects the CAIP-10 accounts of the supported namespaces.
func sessionAccounts(ns map[string]namespace) []string {
	var out []string
	for _, n := range []string{account.NamespaceEIP155, account.NamespaceSolana} {
		out = append(out, ns[n].Accounts...)
	}
	return out
}

// SolanaSignMessage asks the wallet to sign msg as plain text with the
// base58 public key and returns the signature string (base58).
func (c *Client) SolanaSignMessage(ctx context.Context, chainID, pubkey string, msg []byte) (string, error) {
	res, err := c.Request(ctx, chainID, "solana_signMessage", map[string]string{"message": base58(msg), "pubkey": pubkey})
	if err != nil {
		return "", err
	}
	var r struct {
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(res, &r); err != nil || r.Signature == "" {
		return "", fmt.Errorf("the wallet returned %s instead of a signature", res)
	}
	return r.Signature, nil
}

// PersonalSign asks the wallet to sign msg with address on chainID and
// returns the signature string.
func (c *Client) PersonalSign(ctx context.Context, chainID, address string, msg []byte) (string, error) {
	res, err := c.Request(ctx, chainID, "personal_sign", []string{"0x" + hex.EncodeToString(msg), address})
	if err != nil {
		return "", err
	}
	var sig string
	if err := json.Unmarshal(res, &sig); err != nil {
		return "", fmt.Errorf("the wallet returned %s instead of a signature", res)
	}
	return sig, nil
}

// Disconnect tells the wallet the session is over.
func (c *Client) Disconnect(ctx context.Context) error {
	params, _ := json.Marshal(map[string]any{"code": 6000, "message": "User disconnected."})
	return c.send(ctx, c.sess.Topic, c.symKey, rpc{ID: payloadID(), Method: "wc_sessionDelete", Params: params}, tagSessionDelete, false)
}

// Account is one address of the session with the chain to sign on.
type Account struct {
	ID      account.ID
	ChainID string // eip155:<n> or solana:<genesis hash prefix>
	Address string // as the wallet reported it
}

// Accounts parses the session's CAIP-10 accounts, one entry per address
// (the first chain wins), skipping anything unsupported.
func (s *Session) ParsedAccounts() []Account {
	var out []Account
	seen := map[account.ID]bool{}
	for _, a := range s.Accounts {
		parts := strings.Split(a, ":")
		if len(parts) != 3 {
			continue
		}
		id, err := account.Normalize(parts[0], parts[2])
		if err != nil || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, Account{ID: id, ChainID: parts[0] + ":" + parts[1], Address: parts[2]})
	}
	return out
}
