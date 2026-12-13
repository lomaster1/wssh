// Package bridge lets a browser wallet sign for wssh (SPEC 10, stage 3).
//
// Run serves a page on 127.0.0.1 at a random (or a configured fixed) port
// under a random 256-bit path, opens the browser on it and waits for the
// page to POST one result.
// The page uses NEAR Connect for NEAR wallets and the Wallet Standard for
// Solana browser extensions.
//
// The server answers only requests that carry the secret path and
// Host: 127.0.0.1:<port> (a DNS-rebinding page has another Host). The
// result must come with Origin http://127.0.0.1:<port> and a JSON body, so
// other web pages cannot post one with a simple form or fetch. It is
// accepted once. Whatever the page returns is checked by the caller with
// the server's verification code before it is used.
package bridge

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode"
)

//go:embed assets/index.html assets/app.js assets/near-connect.js
var assets embed.FS

// Modes.
const (
	ModeSign     = "sign"     // sign Message
	ModeIdentify = "identify" // report the account (NEAR: by signing Message)
)

// Request is what the page is asked to do. It is served as JSON.
type Request struct {
	Mode string `json:"mode"`
	// Chains lists the namespaces the page offers: "near", "solana".
	Chains []string `json:"chains"`
	// Account is the expected account (<namespace>:<account>), or empty to
	// let the user choose in the wallet.
	Account string `json:"account,omitempty"`
	// Message is the text to sign, shown on the page as well.
	Message string `json:"message,omitempty"`
	// Nonce (64 hex digits) and Recipient are the NEP-413 parameters.
	Nonce     string `json:"nonce,omitempty"`
	Recipient string `json:"recipient,omitempty"`
	// Title is shown on the page, e.g. "Log in to prod-1 as deploy".
	Title string `json:"title"`
}

// Result is what the page posts back. Everything in it is untrusted.
type Result struct {
	Namespace string `json:"namespace"`
	Account   string `json:"account"`
	Signature string `json:"signature,omitempty"`
	PublicKey string `json:"publicKey,omitempty"`
	// Error is set when the user cancelled on the page.
	Error string `json:"error,omitempty"`
}

// Options configure Run.
type Options struct {
	// Open opens url in a browser. An error is reported on Status, and the
	// user can still open the URL by hand.
	Open func(url string) error
	// Status receives the URL and progress lines.
	Status io.Writer
	// Port is a fixed port to listen on; 0 picks a random free one. A fixed
	// port keeps the page's origin stable, so wallets can remember it.
	Port int
}

// ErrCancelled means the user cancelled on the page.
var ErrCancelled = errors.New("cancelled in the browser")

const maxBody = 16 << 10

// Run serves the page until it posts a result or ctx ends.
func Run(ctx context.Context, req Request, opts Options) (Result, error) {
	reqJSON, err := json.Marshal(req)
	if err != nil {
		return Result{}, err
	}
	ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", opts.Port))
	if err != nil {
		if opts.Port != 0 {
			return Result{}, fmt.Errorf("cannot listen on 127.0.0.1:%d (bridge_port; is another wssh waiting for the browser?): %w", opts.Port, err)
		}
		return Result{}, fmt.Errorf("cannot listen on 127.0.0.1: %w", err)
	}
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		ln.Close()
		return Result{}, err
	}
	h := &handler{
		host:    ln.Addr().String(),
		prefix:  "/" + hex.EncodeToString(secret[:]) + "/",
		request: reqJSON,
		result:  make(chan Result, 1),
	}
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()

	url := "http://" + h.host + h.prefix
	if opts.Status != nil {
		fmt.Fprintf(opts.Status, "wssh: continue in the browser; if it did not open, open this URL yourself:\n\n  %s\n\n", url)
	}
	if opts.Open != nil {
		if err := opts.Open(url); err != nil && opts.Status != nil {
			fmt.Fprintf(opts.Status, "wssh: cannot start a browser: %v\n", err)
		}
	}
	select {
	case r := <-h.result:
		if r.Error != "" {
			return r, fmt.Errorf("%w: %s", ErrCancelled, Sanitize(r.Error))
		}
		return r, nil
	case <-ctx.Done():
		return Result{}, ctx.Err()
	}
}

// Sanitize makes text from the page safe to print on a terminal: printable
// characters only, at most 200 of them.
func Sanitize(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n == 200 {
			b.WriteString("…")
			break
		}
		if !unicode.IsPrint(r) {
			r = '?'
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

type handler struct {
	host    string // 127.0.0.1:<port>
	prefix  string // /<secret>/
	request []byte

	mu     sync.Mutex
	done   bool
	result chan Result
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	hd := w.Header()
	hd.Set("Cache-Control", "no-store")
	// The URL holds the secret: never send it on to wallet sites.
	hd.Set("Referrer-Policy", "no-referrer")
	hd.Set("X-Content-Type-Options", "nosniff")
	// No script restrictions: NEAR Connect runs wallet code in sandboxed
	// iframes it builds itself, and loads wallet manifests from the web.
	hd.Set("Content-Security-Policy", "frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'")

	if r.Host != h.host {
		http.Error(w, "wrong host", http.StatusMisdirectedRequest)
		return
	}
	base, p := h.prefix[:len(h.prefix)-1], r.URL.Path // base is /<secret>
	if len(p) < len(base) || subtle.ConstantTimeCompare([]byte(p[:len(base)]), []byte(base)) != 1 {
		http.NotFound(w, r)
		return
	}
	switch rest := p[len(base):]; rest {
	case "", "/":
		if rest == "" {
			http.Redirect(w, r, h.prefix, http.StatusFound)
			return
		}
		h.asset(w, r, "index.html")
	case "/app.js":
		h.asset(w, r, "app.js")
	case "/near-connect.js":
		h.asset(w, r, "near-connect.js")
	case "/request":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		hd.Set("Content-Type", "application/json")
		_, _ = w.Write(h.request)
	case "/result":
		h.post(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (h *handler) asset(w http.ResponseWriter, r *http.Request, name string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	b, err := assets.ReadFile("assets/" + name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	ct := "text/html; charset=utf-8"
	if strings.HasSuffix(name, ".js") {
		ct = "text/javascript; charset=utf-8"
	}
	w.Header().Set("Content-Type", ct)
	_, _ = w.Write(b)
}

func (h *handler) post(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Get("Origin") != "http://"+h.host {
		http.Error(w, "wrong origin", http.StatusForbidden)
		return
	}
	if ct, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || ct != "application/json" {
		http.Error(w, "want application/json", http.StatusUnsupportedMediaType)
		return
	}
	var res Result
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&res); err != nil {
		http.Error(w, "bad result", http.StatusBadRequest)
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.done {
		http.Error(w, "a result was already received", http.StatusConflict)
		return
	}
	h.done = true
	h.result <- res
	w.WriteHeader(http.StatusNoContent)
}
