package challenge

import (
	"errors"
	"strings"
	"testing"

	"github.com/lomaster1/wssh/shared/proto"
)

const (
	fp    = "SHA256:2fl1x8+ACfUB2UA3eV5mXLJY5Wr04K93N7nH6iN4OoY"
	other = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
	now   = 1797084300
)

func msg(t *testing.T, edit func(m *proto.Message)) []byte {
	t.Helper()
	m := proto.Message{Flow: proto.FlowServer, Server: "prod-1", Host: fp, User: "deploy", TS: now, Nonce: strings.Repeat("3f", 32)}
	if edit != nil {
		edit(&m)
	}
	b, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var expect = Expect{Host: fp, User: "deploy", Server: "prod-1", Now: now}

func TestAccepts(t *testing.T) {
	for _, d := range []int64{-600, 0, 600} {
		m, warn, err := Check(msg(t, func(m *proto.Message) { m.TS += d }), expect)
		if err != nil || len(warn) != 0 || m.Server != "prod-1" {
			t.Fatalf("d=%d: %v %v", d, warn, err)
		}
	}
	// Name in another case: no warning.
	e := expect
	e.Server = "PROD-1"
	if _, warn, err := Check(msg(t, nil), e); err != nil || len(warn) != 0 {
		t.Fatalf("%v %v", warn, err)
	}
}

func TestServerMismatchOnlyWarns(t *testing.T) {
	e := expect
	e.Server = "203.0.113.10"
	_, warn, err := Check(msg(t, nil), e)
	if err != nil || len(warn) != 1 || !strings.Contains(warn[0], `"prod-1"`) {
		t.Fatalf("%v %v", warn, err)
	}
}

func TestRejects(t *testing.T) {
	cases := []struct {
		name string
		msg  []byte
		want string
	}{
		{"other host key (relay)", msg(t, func(m *proto.Message) { m.Host = other }), "another server"},
		{"other user", msg(t, func(m *proto.Message) { m.User = "root" }), `user "root"`},
		{"client flow", msg(t, func(m *proto.Message) { m.Flow = proto.FlowClient }), "not for the server flow"},
		{"too old", msg(t, func(m *proto.Message) { m.TS -= 601 }), "clock"},
		{"too new", msg(t, func(m *proto.Message) { m.TS += 601 }), "clock"},
		{"not canonical", []byte(strings.Replace(string(msg(t, nil)), "flow: server", "flow:  server", 1)), "malformed"},
		{"trailing newline", append(msg(t, nil), '\n'), "malformed"},
		{"other header", []byte(strings.Replace(string(msg(t, nil)), "wssh login v1", "wssh login v2", 1)), "malformed"},
		{"upper-case nonce", []byte(strings.Replace(string(msg(t, nil)), strings.Repeat("3f", 32), strings.Repeat("3F", 32), 1)), "malformed"},
		{"offset time", []byte(strings.Replace(string(msg(t, nil)), "Z\nnonce", "+00:00\nnonce", 1)), "malformed"},
		{"empty", nil, "malformed"},
		{"too long", []byte(strings.Repeat("a", 361)), "malformed"},
	}
	for _, c := range cases {
		_, _, err := Check(c.msg, expect)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	_, _, err := Check(msg(t, func(m *proto.Message) { m.Host = other }), expect)
	if !errors.Is(err, ErrWrongHost) || !strings.Contains(err.Error(), "nothing was signed") {
		t.Errorf("relay error: %v", err)
	}
}
