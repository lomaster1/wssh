package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestParseArgs(t *testing.T) {
	cases := []struct {
		args   []string
		cmd    string
		config string
		bad    bool
	}{
		{args: []string{"verify"}, cmd: "verify", config: defaultConfig},
		{args: []string{"--config=/tmp/x.conf", "challenge"}, cmd: "challenge", config: "/tmp/x.conf"},
		{args: []string{"challenge", "--config", "/tmp/y.conf"}, cmd: "challenge", config: "/tmp/y.conf"},
		{args: []string{}, bad: true},
		{args: []string{"--config"}, bad: true},
		{args: []string{"--config=", "verify"}, bad: true},
		{args: []string{"--debug", "verify"}, bad: true},
		{args: []string{"verify", "extra"}, bad: true},
	}
	for _, c := range cases {
		o, err := parseArgs(c.args)
		if c.bad {
			if err == nil {
				t.Errorf("%v: expected error", c.args)
			}
			continue
		}
		if err != nil || o.cmd != c.cmd || o.config != c.config {
			t.Errorf("%v: got %+v, %v", c.args, o, err)
		}
	}
}

// Until the stages that implement them, every subcommand must deny.
func TestStubsDeny(t *testing.T) {
	for _, cmd := range []string{"verify", "challenge", "verify-challenge", "check-config"} {
		var out, errb bytes.Buffer
		if code := run([]string{cmd}, strings.NewReader(""), &out, &errb); code == exitOK {
			t.Errorf("%s: exit 0", cmd)
		}
	}
	var out, errb bytes.Buffer
	if code := run([]string{"bogus"}, strings.NewReader(""), &out, &errb); code != exitUsage {
		t.Errorf("unknown subcommand: exit %d", code)
	}
}
