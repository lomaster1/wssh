package askpass

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func envOf(s *Server) func(string) string {
	m := map[string]string{}
	for _, kv := range s.Env("/usr/bin/wssh") {
		k, v, _ := strings.Cut(kv, "=")
		m[k] = v
	}
	return func(k string) string { return m[k] }
}

func TestClassify(t *testing.T) {
	cases := map[string]Kind{
		"Password: ":                     KindPassword,
		"(deploy@prod-1) Password: ":     KindPassword,
		"deploy@prod-1's password: ":     KindPassword,
		"PASSWORD:":                      KindPassword,
		"(deploy@h) wssh-challenge:v1:x": KindChallenge,
		"Enter passphrase for key '/home/u/.ssh/id_ed25519': ":                  KindOther,
		"Are you sure you want to continue connecting (yes/no/[fingerprint])? ": KindOther,
		"Verification code: ": KindOther,
	}
	for p, want := range cases {
		if got := Classify(p); got != want {
			t.Errorf("Classify(%q) = %v, want %v", p, got, want)
		}
	}
}

func TestRoundTripAndSingleUse(t *testing.T) {
	var calls atomic.Int32
	s, err := Listen(func(_ context.Context, kind Kind, prompt string) (string, error) {
		calls.Add(1)
		if kind != KindPassword || !strings.Contains(prompt, "Password") {
			t.Errorf("handler got %v %q", kind, prompt)
		}
		return "v1:token", nil
	}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	dir := s.dir
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v %v", fi.Mode(), err)
	}
	get := envOf(s)
	got, err := Ask("Password: ", get)
	if err != nil || got != "v1:token" {
		t.Fatalf("Ask = %q, %v", got, err)
	}
	if !s.Handled() {
		t.Fatal("Handled() = false")
	}
	if _, err := Ask("Password: ", get); err == nil || !strings.Contains(err.Error(), "at most once") {
		t.Fatalf("second Ask: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("handler called %d times", calls.Load())
	}
	s.Close()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("socket directory not removed")
	}
}

func TestWrongSecret(t *testing.T) {
	s, err := Listen(func(context.Context, Kind, string) (string, error) {
		t.Error("handler called with a wrong secret")
		return "", nil
	}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	get := envOf(s)
	bad := func(k string) string {
		if k == EnvSecret {
			return strings.Repeat("0", 64)
		}
		return get(k)
	}
	if _, err := Ask("Password: ", bad); err == nil || !strings.Contains(err.Error(), "bad secret") {
		t.Fatalf("err = %v", err)
	}
	if s.Handled() {
		t.Fatal("a rejected request consumed the single signature")
	}
}

func TestOtherPromptsNeverReachParent(t *testing.T) {
	if _, err := Ask("Enter passphrase for key: ", func(string) string { return "" }); !errors.Is(err, ErrNotOurs) {
		t.Fatalf("err = %v", err)
	}
}

func TestHandlerErrorAndTimeout(t *testing.T) {
	s, err := Listen(func(ctx context.Context, _ Kind, _ string) (string, error) {
		<-ctx.Done()
		return "", errors.New("timed out waiting for the wallet")
	}, 50*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := Ask("Password:", envOf(s)); err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("err = %v", err)
	}
}

func TestResponseWithNewlineRejected(t *testing.T) {
	s, err := Listen(func(context.Context, Kind, string) (string, error) {
		return "v1:x\nsecond line", nil
	}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := Ask("Password:", envOf(s)); err == nil {
		t.Fatal("multi-line response accepted")
	}
}

func TestCloseCancelsPendingRequest(t *testing.T) {
	started := make(chan struct{})
	s, err := Listen(func(ctx context.Context, _ Kind, _ string) (string, error) {
		close(started)
		<-ctx.Done()
		return "", ctx.Err()
	}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = Ask("Password:", envOf(s)) }()
	<-started
	done := make(chan struct{})
	go func() { s.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close blocked on a pending wallet request")
	}
}
