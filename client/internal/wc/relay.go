package wc

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// DefaultRelayURL is the public WalletConnect relay.
const DefaultRelayURL = "wss://relay.walletconnect.org"

// delivery is a message the relay pushed for a subscribed topic.
type delivery struct {
	Topic   string
	Message string // base64 envelope
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *rpcError) Error() string { return fmt.Sprintf("%s (code %d)", e.Message, e.Code) }

type rpcResponse struct {
	result json.RawMessage
	err    *rpcError
}

// relay is one WebSocket connection to the relay.
type relay struct {
	ws       *websocket.Conn
	incoming chan delivery
	done     chan struct{}

	mu      sync.Mutex
	pending map[int64]chan rpcResponse
	err     error
	closed  bool
}

// payloadID returns a JSON-RPC id shaped like the JS SDK's: milliseconds *
// 10^6 + 6 random digits. The relay rejects small sequential ids.
func payloadID() int64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return time.Now().UnixMilli()*1_000_000 + int64(binary.BigEndian.Uint64(b[:])%1_000_000)
}

// dialRelay connects with a fresh JWT for key.
func dialRelay(ctx context.Context, relayURL, projectID string, key ed25519.PrivateKey) (*relay, error) {
	sub, err := newKey()
	if err != nil {
		return nil, err
	}
	jwt, err := relayJWT(key, hex.EncodeToString(sub), relayURL, time.Now(), 24*time.Hour)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(relayURL)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	q.Set("auth", jwt)
	q.Set("projectId", projectID)
	q.Set("ua", "wc-2/wssh/go")
	u.RawQuery = q.Encode()

	dctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	ws, resp, err := websocket.Dial(dctx, u.String(), nil)
	if err != nil {
		if resp != nil && (resp.StatusCode == 401 || resp.StatusCode == 403) {
			return nil, fmt.Errorf("the WalletConnect relay refused the connection (HTTP %d): check project_id in the wssh config", resp.StatusCode)
		}
		return nil, fmt.Errorf("cannot connect to the WalletConnect relay %s: %w", relayURL, err)
	}
	ws.SetReadLimit(1 << 20)
	r := &relay{
		ws:       ws,
		incoming: make(chan delivery, 64),
		done:     make(chan struct{}),
		pending:  map[int64]chan rpcResponse{},
	}
	go r.readLoop()
	go r.pingLoop()
	return r, nil
}

func (r *relay) Close() error {
	r.fail(nil)
	return nil
}

func (r *relay) fail(err error) {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.closed = true
	r.err = err
	// Pending calls are released by r.done. Their channels are not closed:
	// readLoop may be about to deliver a response into one of them.
	r.mu.Unlock()
	close(r.done)
	_ = r.ws.Close(websocket.StatusNormalClosure, "")
}

// Err is why the connection ended.
func (r *relay) Err() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err == nil {
		return errors.New("relay connection closed")
	}
	return r.err
}

func (r *relay) write(ctx context.Context, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	wctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return r.ws.Write(wctx, websocket.MessageText, b)
}

func (r *relay) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	id := payloadID()
	ch := make(chan rpcResponse, 1)
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil, r.Err()
	}
	r.pending[id] = ch
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.pending, id)
		r.mu.Unlock()
	}()
	req := struct {
		ID      int64  `json:"id"`
		JSONRPC string `json:"jsonrpc"`
		Method  string `json:"method"`
		Params  any    `json:"params"`
	}{id, "2.0", method, params}
	if err := r.write(ctx, req); err != nil {
		return nil, fmt.Errorf("relay %s: %w", method, err)
	}
	select {
	case resp := <-ch:
		if resp.err != nil {
			return nil, fmt.Errorf("relay %s: %w", method, resp.err)
		}
		return resp.result, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-r.done:
		return nil, r.Err()
	}
}

func (r *relay) subscribe(ctx context.Context, topic string) (string, error) {
	res, err := r.call(ctx, "irn_subscribe", map[string]string{"topic": topic})
	if err != nil {
		return "", err
	}
	var id string
	if err := json.Unmarshal(res, &id); err != nil {
		return "", fmt.Errorf("relay irn_subscribe: unexpected result %s", res)
	}
	return id, nil
}

func (r *relay) unsubscribe(ctx context.Context, topic, id string) error {
	_, err := r.call(ctx, "irn_unsubscribe", map[string]string{"topic": topic, "id": id})
	return err
}

func (r *relay) publish(ctx context.Context, topic, message string, t tagTTL, prompt bool) error {
	params := struct {
		Topic   string `json:"topic"`
		Message string `json:"message"`
		TTL     int    `json:"ttl"`
		Tag     int    `json:"tag"`
		Prompt  bool   `json:"prompt,omitempty"`
	}{topic, message, t.ttl, t.tag, prompt}
	_, err := r.call(ctx, "irn_publish", params)
	return err
}

func (r *relay) readLoop() {
	for {
		_, data, err := r.ws.Read(context.Background())
		if err != nil {
			r.fail(fmt.Errorf("relay connection lost: %w", err))
			return
		}
		var f struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
			Result json.RawMessage `json:"result"`
			Error  *rpcError       `json:"error"`
		}
		if json.Unmarshal(data, &f) != nil {
			continue
		}
		if f.Method == "" {
			var id int64
			if json.Unmarshal(f.ID, &id) != nil {
				continue
			}
			r.mu.Lock()
			ch := r.pending[id]
			r.mu.Unlock()
			if ch != nil {
				select { // buffered; a duplicate response is dropped
				case ch <- rpcResponse{result: f.Result, err: f.Error}:
				default:
				}
			}
			continue
		}
		// Acknowledge every relay request with the same id, or the relay
		// keeps redelivering it.
		ack := struct {
			ID      json.RawMessage `json:"id"`
			JSONRPC string          `json:"jsonrpc"`
			Result  bool            `json:"result"`
		}{f.ID, "2.0", true}
		if err := r.write(context.Background(), ack); err != nil {
			r.fail(fmt.Errorf("relay connection lost: %w", err))
			return
		}
		if f.Method != "irn_subscription" {
			continue
		}
		var p struct {
			Data struct {
				Topic   string `json:"topic"`
				Message string `json:"message"`
			} `json:"data"`
		}
		if json.Unmarshal(f.Params, &p) != nil {
			continue
		}
		select {
		case r.incoming <- delivery{Topic: p.Data.Topic, Message: p.Data.Message}:
		case <-r.done:
			return
		}
	}
}

// pingLoop keeps the connection alive; the relay drops idle sockets.
func (r *relay) pingLoop() {
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-r.done:
			return
		case <-t.C:
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			err := r.ws.Ping(ctx)
			cancel()
			if err != nil {
				r.fail(fmt.Errorf("relay connection lost: %w", err))
				return
			}
		}
	}
}
