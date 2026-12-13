// Package config loads and validates /etc/wssh/wssh.conf (SPEC 4.1).
package config

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/crypto/ssh"

	"github.com/lomaster1/wssh/shared/proto"
)

// Defaults (SPEC 4.1).
const (
	DefaultPath         = "/etc/wssh/wssh.conf"
	DefaultHostKey      = "/etc/ssh/ssh_host_ed25519_key.pub"
	DefaultMaxSkew      = 120
	DefaultChallengeTTL = 120
	DefaultReplayDir    = "/run/wssh/seen"
	DefaultAllowlist    = ".ssh/authorized_addresses"

	maxFileSize  = 64 << 10
	maxSeconds   = 3600
	maxNames     = 64
	hostKeyLimit = 16 << 10
)

// Config is a validated configuration.
type Config struct {
	ServerNames     []string
	HostKeyPath     string
	HostFingerprint string // SHA256:… of the ed25519 host key
	MaxSkew         int64
	ChallengeTTL    int64
	ReplayDir       string
	Allowlist       string // path relative to the user's home directory
}

// HasServerName reports whether name is one of ServerNames, ignoring case.
func (c *Config) HasServerName(name string) bool {
	for _, n := range c.ServerNames {
		if strings.EqualFold(n, name) {
			return true
		}
	}
	return false
}

// RequiredOwner is the uid that must own the configuration file and the host
// key. Tests running as an ordinary user override it.
var RequiredOwner uint32

// ErrInsecure means a file is owned by someone else or writable by others.
var ErrInsecure = errors.New("config: insecure ownership or permissions")

// checkSecure fails unless fi is owned by RequiredOwner and not writable by
// group or others.
func checkSecure(path string, fi fs.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%w: %s: cannot read owner", ErrInsecure, path)
	}
	if st.Uid != RequiredOwner {
		return fmt.Errorf("%w: %s is owned by uid %d, want %d", ErrInsecure, path, st.Uid, RequiredOwner)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%w: %s is writable by group or others (mode %04o)", ErrInsecure, path, fi.Mode().Perm())
	}
	return nil
}

// readSecure reads a regular file that, like its directory, is owned by
// RequiredOwner and not writable by others.
func readSecure(path string, limit int64) ([]byte, error) {
	dir := filepath.Dir(path)
	di, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	if err := checkSecure(dir, di); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("config: %s is not a regular file", path)
	}
	if err := checkSecure(path, fi); err != nil {
		return nil, err
	}
	if fi.Size() > limit {
		return nil, fmt.Errorf("config: %s is larger than %d bytes", path, limit)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("config: %s is larger than %d bytes", path, limit)
	}
	return data, nil
}

// Load reads, checks and parses the configuration file, then loads the host
// key it names.
func Load(path string) (*Config, error) {
	data, err := readSecure(path, maxFileSize)
	if err != nil {
		return nil, err
	}
	c, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	fp, err := LoadHostFingerprint(c.HostKeyPath)
	if err != nil {
		return nil, err
	}
	c.HostFingerprint = fp
	return c, nil
}

// LoadHostFingerprint returns the SHA256 fingerprint of an ed25519 public
// host key file.
func LoadHostFingerprint(path string) (string, error) {
	data, err := readSecure(path, hostKeyLimit)
	if err != nil {
		return "", err
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		return "", fmt.Errorf("config: hostkey %s: %v", path, err)
	}
	if key.Type() != ssh.KeyAlgoED25519 {
		return "", fmt.Errorf("config: hostkey %s is %s, want ssh-ed25519", path, key.Type())
	}
	fp := ssh.FingerprintSHA256(key)
	if !proto.ValidHostFingerprint(fp) {
		return "", fmt.Errorf("config: hostkey %s: unexpected fingerprint format", path)
	}
	return fp, nil
}

// Parse parses the configuration text. It does not read the host key.
func Parse(data []byte) (*Config, error) {
	c := &Config{
		HostKeyPath:  DefaultHostKey,
		MaxSkew:      DefaultMaxSkew,
		ChallengeTTL: DefaultChallengeTTL,
		ReplayDir:    DefaultReplayDir,
		Allowlist:    DefaultAllowlist,
	}
	if len(data) > maxFileSize {
		return nil, errors.New("file too large")
	}
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 4096), maxFileSize)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: expected key = value", lineNo)
		}
		key, val = strings.TrimSpace(key), strings.TrimSpace(val)
		if seen[key] {
			return nil, fmt.Errorf("line %d: duplicate key %q", lineNo, key)
		}
		seen[key] = true
		if err := c.set(key, val); err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNo, err)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(c.ServerNames) == 0 {
		return nil, errors.New("server_names is required")
	}
	return c, nil
}

func (c *Config) set(key, val string) error {
	switch key {
	case "server_names":
		var names []string
		for n := range strings.SplitSeq(val, ",") {
			n = strings.TrimSpace(n)
			if !proto.ValidServerName(n) {
				return fmt.Errorf("server_names: %q is not a valid server name ([A-Za-z0-9._-], 1-64 chars)", n)
			}
			names = append(names, n)
		}
		if len(names) > maxNames {
			return fmt.Errorf("server_names: more than %d names", maxNames)
		}
		c.ServerNames = names
	case "hostkey":
		if !filepath.IsAbs(val) {
			return fmt.Errorf("hostkey: %q must be an absolute path", val)
		}
		c.HostKeyPath = filepath.Clean(val)
	case "max_skew", "challenge_ttl":
		n, err := strconv.ParseInt(val, 10, 64)
		if err != nil || n < 1 || n > maxSeconds {
			return fmt.Errorf("%s: %q must be a number of seconds from 1 to %d", key, val, maxSeconds)
		}
		if key == "max_skew" {
			c.MaxSkew = n
		} else {
			c.ChallengeTTL = n
		}
	case "replay_dir":
		if !filepath.IsAbs(val) || filepath.Clean(val) == "/" {
			return fmt.Errorf("replay_dir: %q must be an absolute directory path", val)
		}
		c.ReplayDir = filepath.Clean(val)
	case "allowlist":
		clean := filepath.Clean(val)
		if val == "" || filepath.IsAbs(clean) || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
			return fmt.Errorf("allowlist: %q must be a path inside the home directory, such as .ssh/authorized_addresses", val)
		}
		c.Allowlist = clean
	default:
		return fmt.Errorf("unknown key %q", key)
	}
	return nil
}
