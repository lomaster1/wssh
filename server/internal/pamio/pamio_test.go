package pamio

import (
	"errors"
	"strings"
	"testing"
)

func TestReadInput(t *testing.T) {
	cases := map[string]string{
		"v1:abc\x00":       "v1:abc",
		"v1:abc\n":         "v1:abc",
		"v1:abc\r\n\x00\n": "v1:abc",
		"line1\nline2\n":   "line1\nline2",
		" keep leading":    " keep leading",
		"":                 "",
	}
	for in, want := range cases {
		got, err := ReadInput(strings.NewReader(in))
		if err != nil || got != want {
			t.Errorf("ReadInput(%q) = %q, %v", in, got, err)
		}
	}
	if _, err := ReadInput(strings.NewReader(strings.Repeat("a", MaxInput+1))); !errors.Is(err, ErrTooLong) {
		t.Fatalf("long input: %v", err)
	}
}

func TestReadEnv(t *testing.T) {
	env := map[string]string{"PAM_USER": "Deploy", "PAM_RHOST": "203.0.113.5\nfake log line"}
	e, err := ReadEnv(func(k string) string { return env[k] })
	if err != nil || e.User != "deploy" {
		t.Fatalf("env = %+v, %v", e, err)
	}
	if strings.ContainsAny(e.RHost, "\n ") {
		t.Fatalf("rhost not sanitized: %q", e.RHost)
	}
	for _, u := range []string{"", "1root", "a b", "../x"} {
		env["PAM_USER"] = u
		if _, err := ReadEnv(func(k string) string { return env[k] }); !errors.Is(err, ErrUser) {
			t.Errorf("PAM_USER=%q: %v", u, err)
		}
	}
}
