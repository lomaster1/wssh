package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lomaster1/wssh/shared/chains/evm"
	"github.com/lomaster1/wssh/shared/proto"
)

func (f *fixture) challenge() ([]byte, int, string) {
	var out, errb bytes.Buffer
	code := run(f.env(), []string{"challenge", "--config=" + f.cfgPath}, strings.NewReader(""), &out, &errb)
	return out.Bytes(), code, errb.String()
}

func (f *fixture) verifyChallenge(stdin string) (int, string) {
	var out, errb bytes.Buffer
	code := run(f.env(), []string{"verify-challenge", "--config=" + f.cfgPath}, strings.NewReader(stdin), &out, &errb)
	if out.Len() != 0 {
		f.t.Errorf("verify-challenge wrote to stdout: %q", out.String())
	}
	return code, errb.String()
}

// response signs msg with keyHex as the wallet would.
func (f *fixture) response(keyHex string, msg []byte) string {
	k := key(f.t, keyHex)
	return proto.Response{Namespace: "eip155", Account: evm.Address(k), Signature: evm.SignPersonal(k, msg)}.String()
}

// input is what pam_wssh writes to verify-challenge.
func input(msg []byte, resp string) string {
	return proto.EncodeChallenge(msg) + "\n" + resp + "\n"
}

func TestChallengeMessage(t *testing.T) {
	f := newFixture(t)
	msg, code, stderr := f.challenge()
	if code != exitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	m, err := proto.ParseMessage(msg)
	if err != nil {
		t.Fatalf("not a canonical message: %v\n%s", err, msg)
	}
	want := proto.Message{Flow: proto.FlowServer, Server: "prod-1", Host: f.hostFP, User: "deploy", TS: f.now.Unix(), Nonce: m.Nonce}
	if m != want {
		t.Fatalf("got %+v\nwant %+v", m, want)
	}
	if p, err := proto.ChallengePrompt(msg); err != nil || len(p) > proto.MaxPromptLen {
		t.Fatalf("prompt %d bytes: %v", len(p), err)
	}
	if bytes.HasSuffix(msg, []byte("\n")) {
		t.Error("trailing newline")
	}
	msg2, _, _ := f.challenge()
	if bytes.Equal(msg, msg2) {
		t.Error("two challenges are identical (nonce not random)")
	}
}

func TestChallengeErrors(t *testing.T) {
	f := newFixture(t)
	f.pamUser = ""
	if _, code, _ := f.challenge(); code == exitOK {
		t.Error("no PAM_USER: challenge issued")
	}
	f = newFixture(t)
	f.cfgPath += ".missing"
	if _, code, _ := f.challenge(); code == exitOK {
		t.Error("missing config: challenge issued")
	}
	f = newFixture(t)
	saved := randRead
	randRead = func([]byte) (int, error) { return 0, errors.New("no entropy") }
	defer func() { randRead = saved }()
	if out, code, _ := f.challenge(); code == exitOK || len(out) != 0 {
		t.Error("challenge issued without randomness")
	}
}

func TestVerifyChallengeAllows(t *testing.T) {
	f := newFixture(t)
	msg, _, _ := f.challenge()
	f.now = f.now.Add(120 * time.Second) // exactly challenge_ttl
	if code, stderr := f.verifyChallenge(input(msg, f.response(allowedKeyHex, msg))); code != exitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	logs := f.logs.String()
	for _, want := range []string{"result=allow", "flow=server", "user=deploy", "account=eip155:0xf39f", "rhost=198.51.100.7"} {
		if !strings.Contains(logs, want) {
			t.Errorf("log lacks %q:\n%s", want, logs)
		}
	}
	if strings.Contains(logs, proto.EncodeChallenge(msg)[:40]) {
		t.Error("log contains the challenge")
	}
}

func TestVerifyChallengeReplay(t *testing.T) {
	f := newFixture(t)
	msg, _, _ := f.challenge()
	in := input(msg, f.response(allowedKeyHex, msg))
	if code, stderr := f.verifyChallenge(in); code != exitOK {
		t.Fatalf("first: exit %d: %s", code, stderr)
	}
	if code, stderr := f.verifyChallenge(in); code == exitOK || !strings.Contains(stderr, "replayed message") {
		t.Fatalf("second: exit %d: %s", code, stderr)
	}
}

func TestVerifyChallengeDenies(t *testing.T) {
	// edit builds a modified, correctly signed challenge (a compromised
	// module or a relay); the response is signed over it.
	signed := func(edit func(m *proto.Message)) func(f *fixture) string {
		return func(f *fixture) string {
			msg, _, _ := f.challenge()
			m, _ := proto.ParseMessage(msg)
			edit(&m)
			b, err := m.Marshal()
			must(f.t, err)
			return input(b, f.response(allowedKeyHex, b))
		}
	}
	cases := []struct {
		name, reason string
		in           func(f *fixture) string
		setup        func(f *fixture)
	}{
		{name: "other host key", reason: "another host key",
			in: signed(func(m *proto.Message) { m.Host = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU" })},
		{name: "other server", reason: "not in server_names", in: signed(func(m *proto.Message) { m.Server = "prod-2" })},
		{name: "other user", reason: "another user", in: signed(func(m *proto.Message) { m.User = "root" })},
		{name: "client flow", reason: "not for the server flow", in: signed(func(m *proto.Message) { m.Flow = proto.FlowClient })},
		{name: "expired", reason: "challenge expired", in: signed(func(m *proto.Message) { m.TS -= 121 })},
		{name: "from the future", reason: "from the future", in: signed(func(m *proto.Message) { m.TS++ })},
		{name: "answer to another challenge", reason: "bad signature",
			in: func(f *fixture) string {
				a, _, _ := f.challenge()
				b, _, _ := f.challenge()
				return input(a, f.response(allowedKeyHex, b))
			}},
		{name: "not in allowlist", reason: "not in the allowlist",
			in: func(f *fixture) string {
				msg, _, _ := f.challenge()
				return input(msg, f.response(strangerKey, msg))
			}},
		{name: "account mismatch", reason: "bad signature",
			in: func(f *fixture) string {
				msg, _, _ := f.challenge()
				r := f.response(allowedKeyHex, msg)
				stranger := evm.Address(key(f.t, strangerKey))
				return input(msg, strings.Replace(r, evm.Address(key(f.t, allowedKeyHex)), stranger, 1))
			}},
		{name: "unsupported namespace", reason: "unsupported namespace",
			in: func(f *fixture) string {
				msg, _, _ := f.challenge()
				return input(msg, "v1:cosmos:cosmos1abc:sig")
			}},
		{name: "malformed response", reason: "malformed response",
			in: func(f *fixture) string {
				msg, _, _ := f.challenge()
				return input(msg, "v1:eip155:nonsense")
			}},
		{name: "too long response", reason: "malformed response",
			in: func(f *fixture) string {
				msg, _, _ := f.challenge()
				return input(msg, strings.Repeat("a", 513))
			}},
		{name: "bad base64", reason: "malformed challenge",
			in: func(f *fixture) string { return "!!!\n" + f.response(allowedKeyHex, []byte("x")) }},
		{name: "padded base64", reason: "malformed challenge",
			in: func(f *fixture) string {
				msg, _, _ := f.challenge()
				return proto.EncodeChallenge(msg) + "==\n" + f.response(allowedKeyHex, msg)
			}},
		{name: "not a message", reason: "malformed challenge",
			in: func(f *fixture) string {
				b := []byte("hello")
				return input(b, f.response(allowedKeyHex, b))
			}},
		{name: "one line", reason: "two lines",
			in: func(f *fixture) string {
				msg, _, _ := f.challenge()
				return proto.EncodeChallenge(msg)
			}},
		{name: "three lines", reason: "two lines",
			in: func(f *fixture) string {
				msg, _, _ := f.challenge()
				return input(msg, f.response(allowedKeyHex, msg)) + "extra\n"
			}},
		{name: "bad allowlist permissions", reason: "writable by group or others",
			in: func(f *fixture) string {
				msg, _, _ := f.challenge()
				return input(msg, f.response(allowedKeyHex, msg))
			},
			setup: func(f *fixture) { must(f.t, os.Chmod(filepath.Join(f.home, ".ssh", "authorized_addresses"), 0o620)) }},
		{name: "no PAM_USER", reason: "",
			in: func(f *fixture) string {
				msg, _, _ := f.challenge()
				return input(msg, f.response(allowedKeyHex, msg))
			},
			setup: func(f *fixture) { f.pamUser = "" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			in := c.in(f)
			if c.setup != nil {
				c.setup(f)
			}
			code, stderr := f.verifyChallenge(in)
			if code == exitOK {
				t.Fatal("allowed")
			}
			if !strings.Contains(stderr, c.reason) {
				t.Fatalf("stderr %q lacks %q", stderr, c.reason)
			}
			if c.reason != "" && !strings.Contains(f.logs.String(), "result=deny") {
				t.Errorf("no deny log:\n%s", f.logs.String())
			}
		})
	}
}

func TestVerifyChallengeTimezoneIndependent(t *testing.T) {
	t.Setenv("TZ", "Asia/Tokyo")
	f := newFixture(t)
	msg, _, _ := f.challenge()
	if !bytes.Contains(msg, []byte("ts: 2026-12-12T14:05:00Z")) {
		t.Fatalf("challenge time is not UTC:\n%s", msg)
	}
	if code, stderr := f.verifyChallenge(input(msg, f.response(allowedKeyHex, msg))); code != exitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
}
