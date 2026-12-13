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
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.ProjectID != "abc123" || c.DefaultAccount != "eip155:0x9b2055d370f73ec7d8a03e965129118dc8f5bf83" ||
		c.ReleaseBaseURL != "https://mirror.example.com/wssh/releases/download" || c.Wallet != Browser {
		t.Fatalf("config = %+v", c)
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
