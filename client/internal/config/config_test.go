package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParse(t *testing.T) {
	c, err := Parse([]byte(`# wssh
project_id = "abc123"                 # Reown project
default_account = "eip155:0x9b2055d370f73ec7d8a03e965129118dc8f5bf83"
release_base_url = "https://mirror.example.com/wssh/releases/download/"
wallet = "browser"
bridge_port = 8765  # fixed, so wallets remember the site
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.ProjectID != "abc123" || c.DefaultAccount != "eip155:0x9b2055d370f73ec7d8a03e965129118dc8f5bf83" ||
		c.ReleaseBaseURL != "https://mirror.example.com/wssh/releases/download" || c.Wallet != Browser || c.BridgePort != 8765 {
		t.Fatalf("config = %+v", c)
	}
}

func TestBridgePortQuoted(t *testing.T) {
	c, err := Parse([]byte(`bridge_port = "9000"`))
	if err != nil || c.BridgePort != 9000 {
		t.Fatalf("%+v %v", c, err)
	}
	if c, err := Parse(nil); err != nil || c.BridgePort != 0 {
		t.Fatalf("default: %+v %v", c, err)
	}
}

func TestParseErrors(t *testing.T) {
	for _, in := range []string{
		`project_id = abc`,
		`project_id = "abc`,
		`project_id = "abc" trailing`,
		`bogus = "x"`,
		`project_id = "a"` + "\n" + `project_id = "b"`,
		`release_base_url = "ftp://x"`,
		`[section]`,
		`wallet = "metamask"`,
		`bridge_port = 80`,
		`bridge_port = 70000`,
		`bridge_port = 87x5`,
		`bridge_port = 8765 8766`,
		`bridge_port = -1`,
	} {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("Parse(%q) accepted", in)
		}
	}
}

func TestLoadAndEnv(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("WSSH_PROJECT_ID", "")
	c, err := Load()
	if err != nil || c.ProjectID != "" {
		t.Fatalf("missing file: %+v, %v", c, err)
	}
	d, err := EnsureDir()
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(d); fi.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", fi.Mode())
	}
	if err := os.WriteFile(filepath.Join(d, "config.toml"), []byte(`project_id = "file"`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WSSH_PROJECT_ID", "env")
	c, err = Load()
	if err != nil || c.ProjectID != "env" {
		t.Fatalf("env override: %+v, %v", c, err)
	}
}
