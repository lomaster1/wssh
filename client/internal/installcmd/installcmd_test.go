package installcmd

import (
	"strings"
	"testing"

	"github.com/lomaster1/wssh/shared/account"
)

var tangem = account.ID{Namespace: "eip155", Account: "0x9B2055D370F73EC7D8A03E965129118DC8F5BF83"}

func base() Options {
	return Options{
		BaseURL: "https://github.com/lomaster1/wssh/releases/download", Version: "v1.2.0",
		User: "deploy", Addresses: Addresses(tangem), Auth: "2fa", Flow: "server",
	}
}

func TestNewServer(t *testing.T) {
	cmd, warns, err := Build(base())
	if err != nil {
		t.Fatal(err)
	}
	want := `curl -fsSL https://github.com/lomaster1/wssh/releases/download/v1.2.0/install.sh | sudo bash -s -- \
  --auth 2fa --flow server --breakglass-user CHANGE_ME \
  --user deploy --address eip155:0x9b2055d370f73ec7d8a03e965129118dc8f5bf83
`
	if cmd != want {
		t.Fatalf("got:\n%s\nwant:\n%s", cmd, want)
	}
	if len(warns) != 1 || !strings.Contains(warns[0], "CHANGE_ME") {
		t.Fatalf("warnings = %q", warns)
	}
}

func TestAddOnly(t *testing.T) {
	o := base()
	o.AddOnly = true
	o.Addresses = append(o.Addresses, Address{ID: account.ID{Namespace: "eip155", Account: "0x1234567890abcdef1234567890abcdef12345678"}})
	cmd, warns, err := Build(o)
	if err != nil || len(warns) != 0 {
		t.Fatal(err, warns)
	}
	want := `curl -fsSL https://github.com/lomaster1/wssh/releases/download/v1.2.0/install.sh | sudo bash -s -- \
  --add-address deploy eip155:0x9b2055d370f73ec7d8a03e965129118dc8f5bf83 \
  --add-address deploy eip155:0x1234567890abcdef1234567890abcdef12345678
`
	if cmd != want {
		t.Fatalf("got:\n%s\nwant:\n%s", cmd, want)
	}
}

func TestInspect(t *testing.T) {
	o := base()
	o.Inspect = true
	o.Breakglass = "admin"
	o.Flow = ""
	cmd, warns, err := Build(o)
	if err != nil || len(warns) != 0 {
		t.Fatal(err, warns)
	}
	want := `curl -fsSLO https://github.com/lomaster1/wssh/releases/download/v1.2.0/install.sh
less install.sh
sudo bash install.sh --auth 2fa --breakglass-user admin \
  --user deploy --address eip155:0x9b2055d370f73ec7d8a03e965129118dc8f5bf83
`
	if cmd != want {
		t.Fatalf("got:\n%s\nwant:\n%s", cmd, want)
	}
}

func TestEitherNeedsNoBreakglass(t *testing.T) {
	o := base()
	o.Auth = "either"
	cmd, warns, err := Build(o)
	if err != nil || len(warns) != 0 || strings.Contains(cmd, "breakglass") {
		t.Fatalf("%q %q %v", cmd, warns, err)
	}
}

func TestWeakComboWarns(t *testing.T) {
	o := base()
	o.Auth, o.Flow, o.Breakglass = "wallet", "client", "admin"
	_, warns, err := Build(o)
	if err != nil || len(warns) != 1 || !strings.Contains(warns[0], "--force-weak") {
		t.Fatalf("%q %v", warns, err)
	}
}

func TestErrors(t *testing.T) {
	for name, edit := range map[string]func(*Options){
		"bad user":       func(o *Options) { o.User = "root; rm -rf /" },
		"bad breakglass": func(o *Options) { o.Breakglass = "$(id)" },
		"bad auth":       func(o *Options) { o.Auth = "none" },
		"bad flow":       func(o *Options) { o.Flow = "both" },
		"no addresses":   func(o *Options) { o.Addresses = nil },
		"bad address":    func(o *Options) { o.Addresses = Addresses(account.ID{Namespace: "eip155", Account: "0x12"}) },
		"bad version":    func(o *Options) { o.Version = "v1 2" },
		"bad base url":   func(o *Options) { o.BaseURL = "file:///etc" },
	} {
		o := base()
		edit(&o)
		if _, _, err := Build(o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDevVersionWarns(t *testing.T) {
	o := base()
	o.Version = "dev"
	o.Breakglass = "admin"
	_, warns, err := Build(o)
	if err != nil || len(warns) != 1 || !strings.Contains(warns[0], "development build") {
		t.Fatalf("%q %v", warns, err)
	}
}

func TestQuote(t *testing.T) {
	for in, want := range map[string]string{
		"deploy":                  "deploy",
		"http://h:8080/x/install": "http://h:8080/x/install",
		"a b":                     "'a b'",
		"it's":                    `'it'\''s'`,
		"$(id)":                   "'$(id)'",
	} {
		if got := Quote(in); got != want {
			t.Errorf("Quote(%q) = %s, want %s", in, got, want)
		}
	}
}

// AKnL4NNf3DGWZJS6cPknBuEGnVsV4A4m5tgebLHaRSZ9 is the ed25519 key of the
// seed 32×0x01.
const nearKey = "AKnL4NNf3DGWZJS6cPknBuEGnVsV4A4m5tgebLHaRSZ9"

func TestNEARAddress(t *testing.T) {
	o := base()
	o.Breakglass = "admin"
	o.Addresses = []Address{{ID: account.ID{Namespace: "near", Account: "alice.near"}, Key: "ed25519:" + nearKey}}
	cmd, _, err := Build(o)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cmd, "--user deploy --address 'near:alice.near ed25519:"+nearKey+"'\n") {
		t.Fatalf("got:\n%s", cmd)
	}
	o.AddOnly = true
	o.Addresses[0].Key = nearKey // without the prefix
	if cmd, _, err = Build(o); err != nil || !strings.Contains(cmd, "--add-address deploy 'near:alice.near ed25519:"+nearKey+"'\n") {
		t.Fatalf("add-only: %v\n%s", err, cmd)
	}

	for name, a := range map[string]Address{
		"near without key":  {ID: account.ID{Namespace: "near", Account: "alice.near"}},
		"near bad key":      {ID: account.ID{Namespace: "near", Account: "alice.near"}, Key: "ed25519:abc"},
		"near bad account":  {ID: account.ID{Namespace: "near", Account: "Alice.near"}, Key: nearKey},
		"eip155 with a key": {ID: tangem, Key: nearKey},
	} {
		o.Addresses = []Address{a}
		if _, _, err := Build(o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
