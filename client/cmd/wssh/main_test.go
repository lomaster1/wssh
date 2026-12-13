package main

import (
	"slices"
	"testing"
	"time"
)

func TestParseGlobal(t *testing.T) {
	fp := "SHA256:2fl1x8+ACfUB2UA3eV5mXLJY5Wr04K93N7nH6iN4OoY"
	g, rest, err := parseGlobal([]string{"--account", "eip155:0xabc", "--timeout=30s", "--hostkey-fingerprint=" + fp, "-p", "2222", "deploy@host", "uptime"})
	if err != nil {
		t.Fatal(err)
	}
	if g.account != "eip155:0xabc" || g.timeout != 30*time.Second || g.fingerprint != fp {
		t.Fatalf("flags = %+v", g)
	}
	if !slices.Equal(rest, []string{"-p", "2222", "deploy@host", "uptime"}) {
		t.Fatalf("rest = %v", rest)
	}

	// wssh flags after the first ssh argument belong to ssh / the remote command.
	_, rest, err = parseGlobal([]string{"host", "--timeout", "5s"})
	if err != nil || !slices.Equal(rest, []string{"host", "--timeout", "5s"}) {
		t.Fatalf("rest = %v, %v", rest, err)
	}

	// "--" ends wssh flags, so a host may be named like a subcommand.
	g, rest, _ = parseGlobal([]string{"--", "pair"})
	if !g.loginOnly || !slices.Equal(rest, []string{"pair"}) {
		t.Fatalf("rest = %v", rest)
	}

	for _, bad := range [][]string{
		{"--timeout"},
		{"--timeout", "soon"},
		{"--timeout=-1s"},
		{"--hostkey-fingerprint", "MD5:aa"},
	} {
		if _, _, err := parseGlobal(bad); err == nil {
			t.Errorf("%v: expected error", bad)
		}
	}
}
