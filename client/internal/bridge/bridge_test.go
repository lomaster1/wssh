package bridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// page plays the browser: it gets the URL from Open and talks to the
// server like app.js does.
type page struct {
	t   *testing.T
	url chan string
}

func newPage(t *testing.T) *page { return &page{t: t, url: make(chan string, 1)} }

func (p *page) open(u string) error { p.url <- u; return nil }

func do(t *testing.T, method, u string, hdr map[string]string, body string) (int, string, http.Header) {
	t.Helper()
	req, err := http.NewRequest(method, u, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		if k == "Host" {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

func origin(u string) string {
	p, _ := url.Parse(u)
	return "http://" + p.Host
}

var testReq = Request{Mode: ModeSign, Chains: []string{"near"}, Message: "wssh login v1\n…", Nonce: strings.Repeat("ab", 32),
	Recipient: "wssh:prod-1", Title: "Log in to prod-1 as deploy"}

func start(t *testing.T, req Request) (*page, chan Result, chan error) {
	t.Helper()
	p := newPage(t)
	res, errc := make(chan Result, 1), make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	go func() {
		r, err := Run(ctx, req, Options{Open: p.open, Status: io.Discard})
		res <- r
		errc <- err
	}()
	return p, res, errc
}

func TestRoundTrip(t *testing.T) {
	p, res, errc := start(t, testReq)
	u := <-p.url
	if !strings.HasPrefix(u, "http://127.0.0.1:") || len(strings.Split(u, "/")[3]) != 64 {
		t.Fatalf("url %s", u)
	}

	code, body, hdr := do(t, "GET", u, nil, "")
	if code != 200 || !strings.Contains(body, `<script src="app.js">`) {
		t.Fatalf("index: %d %s", code, body)
	}
	for _, h := range []string{"Referrer-Policy", "Cache-Control", "Content-Security-Policy", "X-Content-Type-Options"} {
		if hdr.Get(h) == "" {
			t.Errorf("no %s header", h)
		}
	}
	for _, a := range []string{"app.js", "near-connect.js"} {
		if code, _, hdr := do(t, "GET", u+a, nil, ""); code != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "text/javascript") {
			t.Errorf("%s: %d %s", a, code, hdr.Get("Content-Type"))
		}
	}
	code, body, _ = do(t, "GET", u+"request", nil, "")
	var got Request
	if code != 200 || json.Unmarshal([]byte(body), &got) != nil || got.Recipient != "wssh:prod-1" || got.Nonce != testReq.Nonce {
		t.Fatalf("request: %d %s", code, body)
	}

	want := Result{Namespace: "near", Account: "alice.near", Signature: "sig", PublicKey: "ed25519:key"}
	b, _ := json.Marshal(want)
	hdrs := map[string]string{"Origin": origin(u), "Content-Type": "application/json"}
	if code, body, _ := do(t, "POST", u+"result", hdrs, string(b)); code != http.StatusNoContent {
		t.Fatalf("result: %d %s", code, body)
	}
	if r := <-res; r != want {
		t.Fatalf("got %+v", r)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
}

func TestRejects(t *testing.T) {
	p, res, errc := start(t, testReq)
	u := <-p.url
	o := origin(u)
	host := strings.TrimPrefix(o, "http://")
	secret := strings.Split(u, "/")[3]
	other := strings.Replace(u, secret, strings.Repeat("0", 64), 1)
	good := `{"namespace":"near","account":"a.near","signature":"s","publicKey":"k"}`
	json := map[string]string{"Origin": o, "Content-Type": "application/json"}
	cases := []struct {
		name, method, url string
		hdr               map[string]string
		body              string
		want              int
	}{
		{"no secret", "GET", o + "/", nil, "", 404},
		{"wrong secret", "GET", other, nil, "", 404},
		{"wrong secret, result", "POST", other + "result", json, good, 404},
		{"short path", "GET", o + "/" + secret[:10], nil, "", 404},
		{"rebinding host", "GET", u + "request", map[string]string{"Host": "evil.example:" + strings.Split(host, ":")[1]}, "", 421},
		{"localhost host", "GET", u, map[string]string{"Host": "localhost:" + strings.Split(host, ":")[1]}, "", 421},
		{"unknown file", "GET", u + "../etc/passwd", nil, "", 404},
		{"result by GET", "GET", u + "result", nil, "", 405},
		{"request by POST", "POST", u + "request", json, good, 405},
		{"no origin", "POST", u + "result", map[string]string{"Content-Type": "application/json"}, good, 403},
		{"foreign origin", "POST", u + "result", map[string]string{"Origin": "https://evil.example", "Content-Type": "application/json"}, good, 403},
		{"null origin", "POST", u + "result", map[string]string{"Origin": "null", "Content-Type": "application/json"}, good, 403},
		{"form post", "POST", u + "result", map[string]string{"Origin": o, "Content-Type": "text/plain"}, good, 415},
		{"bad json", "POST", u + "result", json, `{"namespace":`, 400},
		{"unknown field", "POST", u + "result", json, `{"namespace":"near","x":1}`, 400},
		{"too big", "POST", u + "result", json, `{"account":"` + strings.Repeat("a", 20000) + `"}`, 400},
	}
	for _, c := range cases {
		if code, body, _ := do(t, c.method, c.url, c.hdr, c.body); code != c.want {
			t.Errorf("%s: %d %s, want %d", c.name, code, body, c.want)
		}
	}
	select {
	case r := <-res:
		t.Fatalf("a rejected request produced %+v, %v", r, <-errc)
	default:
	}

	// The first good result wins; a second one is refused.
	if code, _, _ := do(t, "POST", u+"result", json, good); code != 204 {
		t.Fatalf("good result: %d", code)
	}
	<-res
	<-errc
}

func TestSecondResultRefused(t *testing.T) {
	h := &handler{host: "127.0.0.1:1", prefix: "/s/", result: make(chan Result, 1)}
	post := func() int {
		req, _ := http.NewRequest("POST", "http://127.0.0.1:1/s/result", strings.NewReader(`{"namespace":"near"}`))
		req.Header.Set("Origin", "http://127.0.0.1:1")
		req.Header.Set("Content-Type", "application/json")
		w := &recorder{h: http.Header{}}
		h.ServeHTTP(w, req)
		return w.code
	}
	if c := post(); c != 204 {
		t.Fatalf("first: %d", c)
	}
	if c := post(); c != http.StatusConflict {
		t.Fatalf("second: %d", c)
	}
}

type recorder struct {
	h    http.Header
	code int
	buf  bytes.Buffer
}

func (r *recorder) Header() http.Header { return r.h }
func (r *recorder) Write(b []byte) (int, error) {
	if r.code == 0 {
		r.code = 200
	}
	return r.buf.Write(b)
}
func (r *recorder) WriteHeader(c int) { r.code = c }

func TestCancelAndTimeout(t *testing.T) {
	p, res, errc := start(t, testReq)
	u := <-p.url
	hdrs := map[string]string{"Origin": origin(u), "Content-Type": "application/json"}
	do(t, "POST", u+"result", hdrs, `{"namespace":"","account":"","error":"cancelled by the user\u001b[2J"}`)
	<-res
	err := <-errc
	if !errors.Is(err, ErrCancelled) || strings.Contains(err.Error(), "\x1b") {
		t.Fatalf("cancel: %q", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := Run(ctx, testReq, Options{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timeout: %v", err)
	}
}

func TestSanitize(t *testing.T) {
	if got := Sanitize("a\x1b[31mb\nc"); got != "a?[31mb?c" {
		t.Errorf("got %q", got)
	}
	if got := Sanitize(strings.Repeat("x", 300)); len([]rune(got)) != 201 {
		t.Errorf("not truncated: %d", len(got))
	}
}

func TestFixedPort(t *testing.T) {
	// Find a free port, then ask Run for it.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	p := newPage(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	errc := make(chan error, 1)
	go func() {
		_, err := Run(ctx, testReq, Options{Open: p.open, Status: io.Discard, Port: port})
		errc <- err
	}()
	u := <-p.url
	if !strings.HasPrefix(u, fmt.Sprintf("http://127.0.0.1:%d/", port)) {
		t.Fatalf("url %s", u)
	}

	// The port is taken while the first run waits: a second run says so.
	if _, err := Run(ctx, testReq, Options{Port: port}); err == nil || !strings.Contains(err.Error(), "bridge_port") {
		t.Fatalf("second run on a busy port: %v", err)
	}

	hdrs := map[string]string{"Origin": origin(u), "Content-Type": "application/json"}
	do(t, "POST", u+"result", hdrs, `{"namespace":"near","account":"a.near"}`)
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
}
