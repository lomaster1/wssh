package syslog

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestFormatUTC(t *testing.T) {
	var buf bytes.Buffer
	tokyo := time.FixedZone("JST", 9*3600)
	now := func() time.Time { return time.Date(2026, 12, 12, 23, 5, 0, 0, tokyo) }
	l := NewWriter(&buf, now)
	l.Warning(Fields{"result": "deny", "user": "deploy", "reason": "account not in allowlist", "rhost": ""})
	got := strings.TrimSpace(buf.String())
	want := `ts=2026-12-12T14:05:00Z reason="account not in allowlist" result=deny rhost="" user=deploy`
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}
