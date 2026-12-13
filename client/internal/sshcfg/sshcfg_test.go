package sshcfg

import (
	"crypto/ed25519"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestParseG(t *testing.T) {
	out := "User deploy\nhostname prod-1.example.com\nport 2222\nhostkeyalias none\n" +
		"userknownhostsfile ~/.ssh/known_hosts /dev/null\nglobalknownhostsfile /etc/ssh/ssh_known_hosts\n"
	d, err := parseG([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	if d.Hostname != "prod-1.example.com" || d.Port != 2222 || d.User != "deploy" || d.HostKeyAlias != "" {
		t.Fatalf("dest = %+v", d)
	}
	if len(d.KnownHosts) != 2 || strings.HasPrefix(d.KnownHosts[0], "~") || d.KnownHosts[1] != "/etc/ssh/ssh_known_hosts" {
		t.Fatalf("known hosts = %v", d.KnownHosts)
	}
	if d.LookupName() != "[prod-1.example.com]:2222" {
		t.Fatalf("lookup = %s", d.LookupName())
	}
	d.Port, d.HostKeyAlias = 22, "prod-alias"
	if d.LookupName() != "prod-alias" {
		t.Fatalf("lookup = %s", d.LookupName())
	}
	if _, err := parseG([]byte("port 70000\nhostname a\nuser b\n")); err == nil {
		t.Fatal("bad port accepted")
	}
}

func newKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func keyLine(host string, k ssh.PublicKey) string {
	return host + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

// These tests run the real ssh-keygen, so hashed and [host]:port entries are
// handled exactly as ssh handles them.
func requireSSHKeygen(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
}

func TestFingerprint(t *testing.T) {
	requireSSHKeygen(t)
	dir := t.TempDir()
	k1, k2, revoked := newKey(t), newKey(t), newKey(t)
	kh := filepath.Join(dir, "known_hosts")
	content := strings.Join([]string{
		"# comment",
		keyLine("prod-1.example.com", k1),
		keyLine("[prod-1.example.com]:2222", k2),
		"@revoked " + keyLine("revoked.example.com", revoked),
		"other.example.com ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEmKSENjQEezOmxkZMy7opKgwFB9nkt5YRrYMjNuG5N87uRgg6CLrbo5wAdT/y6v0mKV0U2w0WZ2YB/++Tpockg=",
	}, "\n") + "\n"
	if err := os.WriteFile(kh, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	fp, err := Fingerprint(Dest{Hostname: "prod-1.example.com", Port: 22, KnownHosts: []string{kh}})
	if err != nil || fp != ssh.FingerprintSHA256(k1) {
		t.Fatalf("port 22: %s, %v", fp, err)
	}
	fp, err = Fingerprint(Dest{Hostname: "prod-1.example.com", Port: 2222, KnownHosts: []string{kh}})
	if err != nil || fp != ssh.FingerprintSHA256(k2) {
		t.Fatalf("port 2222: %s, %v", fp, err)
	}
	for _, host := range []string{"other.example.com", "revoked.example.com", "unknown.example.com"} {
		_, err := Fingerprint(Dest{Hostname: host, Port: 22, KnownHosts: []string{kh}})
		if !errors.Is(err, ErrNoEd25519) {
			t.Errorf("%s: err = %v", host, err)
		}
	}
	// Missing files are skipped.
	if _, err := Fingerprint(Dest{Hostname: "prod-1.example.com", Port: 22, KnownHosts: []string{filepath.Join(dir, "nope"), kh}}); err != nil {
		t.Fatal(err)
	}
}

func TestFingerprintHashedAndConflicting(t *testing.T) {
	requireSSHKeygen(t)
	dir := t.TempDir()
	k := newKey(t)
	kh := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(kh, []byte(keyLine("hashed.example.com", k)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("ssh-keygen", "-H", "-f", kh).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen -H: %v %s", err, out)
	}
	fp, err := Fingerprint(Dest{Hostname: "hashed.example.com", Port: 22, KnownHosts: []string{kh}})
	if err != nil || fp != ssh.FingerprintSHA256(k) {
		t.Fatalf("hashed: %s, %v", fp, err)
	}
	// A second, different ed25519 key for the same host is ambiguous.
	f, _ := os.OpenFile(kh, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(keyLine("hashed.example.com", newKey(t)) + "\n")
	f.Close()
	if _, err := Fingerprint(Dest{Hostname: "hashed.example.com", Port: 22, KnownHosts: []string{kh}}); err == nil {
		t.Fatal("conflicting keys accepted")
	}
}
