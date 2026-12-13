// Package replay keeps the O_CREAT|O_EXCL cache of accepted messages that
// rejects a second use of the same signed message (SPEC 4.5).
package replay

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"
)

// ErrReplay means the message was already accepted once.
var ErrReplay = errors.New("replay: message already used")

// ErrInsecure means the cache directory has the wrong owner or permissions.
var ErrInsecure = errors.New("replay: insecure cache directory")

// RequiredOwner is the uid that must own the cache directory (root in
// production; tests override it).
var RequiredOwner uint32

var nameRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Key returns the cache file name for a canonical message: the hex SHA-256 of
// the message, not of the signature, because an ECDSA signature has a second
// valid form.
func Key(msg []byte) string {
	sum := sha256.Sum256(msg)
	return hex.EncodeToString(sum[:])
}

// Cache is the replay cache directory.
type Cache struct {
	Dir    string
	MaxAge time.Duration // entries older than this are removed
	Now    func() time.Time
}

// Use records msg as used. It fails with ErrReplay if it was used before.
// It first removes expired entries.
func (c *Cache) Use(msg []byte) error {
	if err := c.prepare(); err != nil {
		return err
	}
	c.cleanup()
	p := filepath.Join(c.Dir, Key(msg))
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if errors.Is(err, os.ErrExist) {
		return ErrReplay
	}
	if err != nil {
		return fmt.Errorf("replay: %w", err)
	}
	return f.Close()
}

// prepare creates the directory if needed (tmpfiles.d normally does) and
// checks that only its owner can write to it.
func (c *Cache) prepare() error {
	if err := os.MkdirAll(c.Dir, 0o700); err != nil {
		return fmt.Errorf("replay: %w", err)
	}
	fi, err := os.Lstat(c.Dir)
	if err != nil {
		return fmt.Errorf("replay: %w", err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.IsDir() || !ok {
		return fmt.Errorf("%w: %s is not a directory", ErrInsecure, c.Dir)
	}
	if st.Uid != RequiredOwner || fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%w: %s (uid %d, mode %04o)", ErrInsecure, c.Dir, st.Uid, fi.Mode().Perm())
	}
	return nil
}

// cleanup removes cache entries older than MaxAge. Errors are ignored: a
// stale entry only blocks a message that has expired anyway.
func (c *Cache) cleanup() {
	entries, err := os.ReadDir(c.Dir)
	if err != nil {
		return
	}
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	cutoff := now().Add(-c.MaxAge)
	for _, e := range entries {
		if !nameRe.MatchString(e.Name()) || !e.Type().IsRegular() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if info.ModTime().Before(cutoff) {
			_ = os.Remove(filepath.Join(c.Dir, e.Name()))
		}
	}
}
