package config

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

const sample = `# имена сервера
server_names = prod-1, prod-1.example.com, 203.0.113.10
hostkey = /etc/ssh/ssh_host_ed25519_key.pub
max_skew = 120          # client flow
challenge_ttl = 90
replay_dir = /run/wssh/seen
allowlist = .ssh/authorized_addresses
`

func TestParseSample(t *testing.T) {
	c, err := Parse([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(c.ServerNames, ",") != "prod-1,prod-1.example.com,203.0.113.10" {
		t.Fatalf("names = %v", c.ServerNames)
	}
	if c.MaxSkew != 120 || c.ChallengeTTL != 90 || c.ReplayDir != "/run/wssh/seen" || c.Allowlist != ".ssh/authorized_addresses" {
		t.Fatalf("config = %+v", c)
	}
	if !c.HasServerName("PROD-1.example.com") || c.HasServerName("prod-2") {
		t.Fatal("HasServerName")
	}
}

func TestParseDefaults(t *testing.T) {
	c, err := Parse([]byte("server_names = a\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.HostKeyPath != DefaultHostKey || c.MaxSkew != DefaultMaxSkew || c.ChallengeTTL != DefaultChallengeTTL ||
		c.ReplayDir != DefaultReplayDir || c.Allowlist != DefaultAllowlist {
		t.Fatalf("defaults = %+v", c)
	}
}

func TestParseErrors(t *testing.T) {
	for _, in := range []string{
		"",
		"# only a comment\n",
		"max_skew = 10\n",
		"server_names =\n",
		"server_names = a,,b\n",
		"server_names = a b\n",
		"server_names = 2001:db8::1\n",
		"server_names = a\nserver_names = b\n",
		"server_names = a\nunknown = 1\n",
		"server_names = a\nmax_skew = 0\n",
		"server_names = a\nmax_skew = 3601\n",
		"server_names = a\nmax_skew = 1e3\n",
		"server_names = a\nchallenge_ttl = -5\n",
		"server_names = a\nhostkey = relative.pub\n",
		"server_names = a\nreplay_dir = run/seen\n",
		"server_names = a\nreplay_dir = /\n",
		"server_names = a\nallowlist = /etc/addresses\n",
		"server_names = a\nallowlist = ../../etc/shadow\n",
		"server_names = a\nallowlist = ..\n",
		"server_names a\n",
	} {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("Parse(%q) accepted", in)
		}
	}
}

// writeHostKey writes an ed25519 public host key and returns its path.
func writeHostKey(t *testing.T, dir string) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "host.pub")
	if err := os.WriteFile(p, ssh.MarshalAuthorizedKey(sk), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func asCurrentUser(t *testing.T) {
	t.Helper()
	saved := RequiredOwner
	RequiredOwner = uint32(os.Getuid())
	t.Cleanup(func() { RequiredOwner = saved })
}

func TestLoad(t *testing.T) {
	asCurrentUser(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	hk := writeHostKey(t, dir)
	cfg := filepath.Join(dir, "wssh.conf")
	if err := os.WriteFile(cfg, []byte("server_names = prod-1\nhostkey = "+hk+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := Load(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(c.HostFingerprint, "SHA256:") || len(c.HostFingerprint) != 50 {
		t.Fatalf("fingerprint = %q", c.HostFingerprint)
	}

	// World-writable config is refused.
	if err := os.Chmod(cfg, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(cfg); !errors.Is(err, ErrInsecure) {
		t.Fatalf("writable config: %v", err)
	}
	if err := os.Chmod(cfg, 0o644); err != nil {
		t.Fatal(err)
	}

	// Group-writable directory is refused.
	if err := os.Chmod(dir, 0o775); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(cfg); !errors.Is(err, ErrInsecure) {
		t.Fatalf("writable dir: %v", err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Symlinked config is refused.
	link := filepath.Join(dir, "link.conf")
	if err := os.Symlink(cfg, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(link); err == nil {
		t.Fatal("symlink accepted")
	}

	// Owner other than RequiredOwner is refused.
	RequiredOwner = uint32(os.Getuid()) + 1
	if _, err := Load(cfg); !errors.Is(err, ErrInsecure) {
		t.Fatalf("foreign owner: %v", err)
	}
}

func TestHostKeyMustBeEd25519(t *testing.T) {
	asCurrentUser(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "rsa.pub")
	// A syntactically valid ecdsa key line.
	line := "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEmKSENjQEezOmxkZMy7opKgwFB9nkt5YRrYMjNuG5N87uRgg6CLrbo5wAdT/y6v0mKV0U2w0WZ2YB/++Tpockg= test\n"
	if err := os.WriteFile(p, []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadHostFingerprint(p); err == nil || !strings.Contains(err.Error(), "ssh-ed25519") {
		t.Fatalf("err = %v", err)
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(sample))
	f.Add([]byte("server_names = a\n# x\nmax_skew=1"))
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := Parse(data)
		if err != nil {
			return
		}
		if len(c.ServerNames) == 0 || c.MaxSkew < 1 || c.ChallengeTTL < 1 {
			t.Fatalf("invalid config accepted: %+v", c)
		}
		if filepath.IsAbs(c.Allowlist) || strings.HasPrefix(c.Allowlist, "..") {
			t.Fatalf("allowlist escapes home: %q", c.Allowlist)
		}
	})
}
