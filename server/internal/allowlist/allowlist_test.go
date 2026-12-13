package allowlist

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lomaster1/wssh/shared/account"
)

const tangem = "eip155:0x9b2055d370f73ec7d8a03e965129118dc8f5bf83"

func mustID(t *testing.T, s string) account.ID {
	t.Helper()
	id, err := account.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestParse(t *testing.T) {
	l := Parse([]byte(`# comment
eip155:0x9B2055D370F73EC7D8A03E965129118DC8F5BF83   Tangem

eip155:0x1234567890abcdef1234567890abcdef12345678	MetaMask laptop
solana:7S3P4HxJpyyigGzodYwHtCxZyUQe9JiBMHyRWXArAaKv  Phantom
near:alice.near  no key
near:bob.near ed25519:7S3P4HxJpyyigGzodYwHtCxZyUQe9JiBMHyRWXArAaKv  laptop
cosmos:cosmos1abc  future
garbage line here
  # indented comment
eip155:0xshort
`))
	if l.Len() != 4 {
		t.Fatalf("Len = %d", l.Len())
	}
	bob := mustID(t, "near:bob.near")
	if !l.Allows(bob, "7S3P4HxJpyyigGzodYwHtCxZyUQe9JiBMHyRWXArAaKv") {
		t.Fatal("near account with its key not found")
	}
	if l.Allows(bob, "") || l.Allows(bob, "AKnL4NNf3DGWZJS6cPknBuEGnVsV4A4m5tgebLHaRSZ9") || l.Allows(mustID(t, "near:alice.near"), "") {
		t.Fatal("near account allowed without its key")
	}
	if !l.Allows(mustID(t, tangem), "") {
		t.Fatal("tangem address not found (case-insensitive)")
	}
	if !l.Allows(mustID(t, "eip155:0x1234567890ABCDEF1234567890abcdef12345678"), "") {
		t.Fatal("metamask address not found")
	}
	if !l.Allows(mustID(t, "solana:7S3P4HxJpyyigGzodYwHtCxZyUQe9JiBMHyRWXArAaKv"), "") {
		t.Fatal("solana account not found")
	}
	if l.Allows(mustID(t, "eip155:0x0000000000000000000000000000000000000001"), "") {
		t.Fatal("unexpected match")
	}
	if len(l.Warnings) != 4 || !strings.Contains(l.Warnings[0], "without a valid ed25519:<key>") ||
		!strings.Contains(l.Warnings[1], "unsupported namespace") {
		t.Fatalf("warnings = %q", l.Warnings)
	}
}

type fakeUser struct {
	uid  uint32
	home string
}

func withUser(t *testing.T, u fakeUser) {
	t.Helper()
	saved := Lookup
	Lookup = func(string) (uint32, string, error) { return u.uid, u.home, nil }
	t.Cleanup(func() { Lookup = saved })
}

// setupHome creates home/.ssh/authorized_addresses with sane permissions.
func setupHome(t *testing.T) (home, file string) {
	t.Helper()
	home = t.TempDir()
	must(t, os.Chmod(home, 0o755))
	must(t, os.Mkdir(filepath.Join(home, ".ssh"), 0o700))
	file = filepath.Join(home, ".ssh", "authorized_addresses")
	must(t, os.WriteFile(file, []byte(tangem+" Tangem\n"), 0o600))
	withUser(t, fakeUser{uid: uint32(os.Getuid()), home: home})
	return home, file
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestLoad(t *testing.T) {
	_, file := setupHome(t)
	l, err := Load("deploy", ".ssh/authorized_addresses")
	if err != nil {
		t.Fatal(err)
	}
	if !l.Allows(mustID(t, tangem), "") {
		t.Fatal("entry missing")
	}
	// Readable by others is fine (like authorized_keys); writable is not.
	must(t, os.Chmod(file, 0o644))
	if _, err := Load("deploy", ".ssh/authorized_addresses"); err != nil {
		t.Fatalf("0644: %v", err)
	}
}

func TestLoadInsecure(t *testing.T) {
	cases := []struct {
		name  string
		setup func(home, file string)
	}{
		{"file group-writable", func(_, f string) { must(t, os.Chmod(f, 0o620)) }},
		{"file world-writable", func(_, f string) { must(t, os.Chmod(f, 0o602)) }},
		{".ssh group-writable", func(h, _ string) { must(t, os.Chmod(filepath.Join(h, ".ssh"), 0o770)) }},
		{"home world-writable", func(h, _ string) { must(t, os.Chmod(h, 0o757)) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			home, file := setupHome(t)
			c.setup(home, file)
			if _, err := Load("deploy", ".ssh/authorized_addresses"); !errors.Is(err, ErrInsecure) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestLoadForeignOwner(t *testing.T) {
	if os.Getuid() == 0 {
		// Files we create are owned by root, which is always accepted;
		// pretend the user is someone else and root is not the owner.
		t.Skip("cannot create files owned by another user without chown games")
	}
	home, _ := setupHome(t)
	withUser(t, fakeUser{uid: uint32(os.Getuid()) + 1, home: home})
	if _, err := Load("deploy", ".ssh/authorized_addresses"); !errors.Is(err, ErrInsecure) {
		t.Fatalf("err = %v", err)
	}
}

func TestLoadForeignOwnerAsRoot(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root to chown")
	}
	home, file := setupHome(t)
	withUser(t, fakeUser{uid: 4242, home: home})
	must(t, os.Chown(file, 4343, 4343))
	if _, err := Load("deploy", ".ssh/authorized_addresses"); !errors.Is(err, ErrInsecure) {
		t.Fatalf("err = %v", err)
	}
	must(t, os.Chown(file, 4242, 4242))
	if _, err := Load("deploy", ".ssh/authorized_addresses"); err != nil {
		t.Fatalf("owned by user: %v", err)
	}
}

func TestLoadSymlinkAndMissing(t *testing.T) {
	home, file := setupHome(t)
	other := filepath.Join(home, "elsewhere")
	must(t, os.WriteFile(other, []byte(tangem+"\n"), 0o600))
	must(t, os.Remove(file))
	must(t, os.Symlink(other, file))
	if _, err := Load("deploy", ".ssh/authorized_addresses"); err == nil {
		t.Fatal("symlink accepted")
	}
	must(t, os.Remove(file))
	if _, err := Load("deploy", ".ssh/authorized_addresses"); err == nil {
		t.Fatal("missing file accepted")
	}
}

func TestLoadOutsideHome(t *testing.T) {
	setupHome(t)
	if _, err := Load("deploy", "../etc/passwd"); err == nil {
		t.Fatal("path outside home accepted")
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(tangem + " x\n# c\nsolana:abc\n"))
	f.Add([]byte("near:bob.near ed25519:7S3P4HxJpyyigGzodYwHtCxZyUQe9JiBMHyRWXArAaKv x\nnear:a.near\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		l := Parse(data)
		for _, e := range l.entries {
			if _, err := account.Parse(e.id.String()); err != nil {
				t.Fatalf("entry %q does not re-parse", e.id)
			}
		}
	})
}
