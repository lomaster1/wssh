package replay

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func newCache(t *testing.T) *Cache {
	t.Helper()
	saved := RequiredOwner
	RequiredOwner = uint32(os.Getuid())
	t.Cleanup(func() { RequiredOwner = saved })
	return &Cache{Dir: filepath.Join(t.TempDir(), "seen"), MaxAge: 240 * time.Second}
}

func TestUseOnce(t *testing.T) {
	c := newCache(t)
	if err := c.Use([]byte("message A")); err != nil {
		t.Fatal(err)
	}
	if err := c.Use([]byte("message A")); !errors.Is(err, ErrReplay) {
		t.Fatalf("second use: %v", err)
	}
	if err := c.Use([]byte("message B")); err != nil {
		t.Fatalf("other message: %v", err)
	}
	fi, err := os.Stat(c.Dir)
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v, %v", fi.Mode(), err)
	}
}

func TestCleanup(t *testing.T) {
	c := newCache(t)
	if err := c.Use([]byte("old")); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(c.Dir, Key([]byte("old")))
	past := time.Now().Add(-time.Hour)
	if err := os.Chtimes(old, past, past); err != nil {
		t.Fatal(err)
	}
	foreign := filepath.Join(c.Dir, "keep-me")
	if err := os.WriteFile(foreign, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(foreign, past, past); err != nil {
		t.Fatal(err)
	}
	if err := c.Use([]byte("new")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatal("expired entry not removed")
	}
	if _, err := os.Stat(foreign); err != nil {
		t.Fatal("unrelated file removed")
	}
	// After cleanup the old message could be used again, but by then its
	// timestamp is outside the accepted window, so verify rejects it first.
}

func TestInsecureDir(t *testing.T) {
	c := newCache(t)
	if err := os.MkdirAll(c.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(c.Dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := c.Use([]byte("x")); !errors.Is(err, ErrInsecure) {
		t.Fatalf("err = %v", err)
	}
	if err := os.Chmod(c.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	RequiredOwner++
	if err := c.Use([]byte("x")); !errors.Is(err, ErrInsecure) {
		t.Fatalf("foreign owner: %v", err)
	}
}

func TestKeyIsMessageHash(t *testing.T) {
	if Key([]byte("abc")) != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatal("Key is not sha256 hex")
	}
}
