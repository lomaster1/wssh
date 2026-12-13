// Package allowlist reads ~<user>/.ssh/authorized_addresses and checks its
// ownership and permissions like sshd StrictModes (SPEC 3.4).
package allowlist

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/lomaster1/wssh/shared/account"
	"github.com/lomaster1/wssh/shared/chains/near"
	"github.com/lomaster1/wssh/shared/chains/solana"
)

const maxFileSize = 64 << 10

// ErrInsecure means the file or a directory above it has the wrong owner or
// is writable by group or others.
var ErrInsecure = errors.New("allowlist: insecure ownership or permissions")

// entry is one allowed account; key is the base58 public key for namespaces
// whose accounts have several keys (NEAR), empty otherwise.
type entry struct {
	id  account.ID
	key string
}

// List is a parsed allowlist.
type List struct {
	entries []entry
	// Warnings describe skipped lines (unknown namespace, malformed entry).
	Warnings []string
}

// Allows reports whether id, signing with key (NEAR; empty otherwise), is
// allowed. EVM addresses are stored lowercased by account.Normalize, so
// comparison is case-insensitive.
func (l *List) Allows(id account.ID, key string) bool {
	for _, e := range l.entries {
		if e.id == id && e.key == key {
			return true
		}
	}
	return false
}

// Len returns the number of usable entries.
func (l *List) Len() int { return len(l.entries) }

// Parse parses allowlist text: one "<namespace>:<account>" per line, an
// optional comment after whitespace, '#' lines and blank lines ignored.
// NEAR lines name the key too: "near:<account_id> ed25519:<base58 key>".
func Parse(data []byte) *List {
	l := &List{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 4096), maxFileSize)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		id, err := account.Parse(fields[0])
		switch {
		case errors.Is(err, account.ErrUnsupportedNamespace):
			l.Warnings = append(l.Warnings, fmt.Sprintf("line %d: skipped entry with unsupported namespace", n))
		case err != nil:
			l.Warnings = append(l.Warnings, fmt.Sprintf("line %d: skipped malformed entry", n))
		case account.NeedsKey(id.Namespace):
			key, ok := "", len(fields) > 1 && strings.HasPrefix(fields[1], near.KeyPrefix)
			if ok {
				k, err := near.ParsePublicKey(fields[1])
				key, ok = solana.EncodeBase58(k), err == nil
			}
			if !ok {
				l.Warnings = append(l.Warnings, fmt.Sprintf("line %d: skipped %s entry without a valid ed25519:<key>", n, id.Namespace))
				continue
			}
			l.entries = append(l.entries, entry{id, key})
		default:
			l.entries = append(l.entries, entry{id: id})
		}
	}
	if sc.Err() != nil {
		l.Warnings = append(l.Warnings, "file has an over-long line; the rest was ignored")
	}
	return l
}

// Lookup resolves a login name to uid and home directory. With CGO disabled,
// os/user reads /etc/passwd only.
var Lookup = func(name string) (uid uint32, home string, err error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, "", err
	}
	id, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return 0, "", fmt.Errorf("allowlist: bad uid %q", u.Uid)
	}
	return uint32(id), u.HomeDir, nil
}

// Load reads the allowlist of a user. rel is the path relative to the home
// directory (config "allowlist"). Like sshd StrictModes, the file and every
// directory from it up to the home directory must be owned by the user or
// root and not writable by group or others; the file must not be a symlink.
func Load(username, rel string) (*List, error) {
	uid, home, err := Lookup(username)
	if err != nil {
		return nil, fmt.Errorf("allowlist: unknown user: %w", err)
	}
	if !filepath.IsAbs(home) {
		return nil, fmt.Errorf("allowlist: home directory %q is not absolute", home)
	}
	home = filepath.Clean(home)
	path := filepath.Join(home, rel)
	if !strings.HasPrefix(path, home+string(filepath.Separator)) {
		return nil, fmt.Errorf("allowlist: %q is outside the home directory", rel)
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		fi, err := os.Stat(dir)
		if err != nil {
			return nil, err
		}
		if err := checkSecure(dir, fi, uid); err != nil {
			return nil, err
		}
		if dir == home {
			break
		}
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("allowlist: %s is not a regular file", path)
	}
	if err := checkSecure(path, fi, uid); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFileSize {
		return nil, fmt.Errorf("allowlist: %s is larger than %d bytes", path, maxFileSize)
	}
	return Parse(data), nil
}

func checkSecure(path string, fi fs.FileInfo, uid uint32) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%w: %s: cannot read owner", ErrInsecure, path)
	}
	if st.Uid != uid && st.Uid != 0 {
		return fmt.Errorf("%w: %s is owned by uid %d, want the user or root", ErrInsecure, path, st.Uid)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%w: %s is writable by group or others (mode %04o)", ErrInsecure, path, fi.Mode().Perm())
	}
	return nil
}
