// Package config loads ~/.config/wssh/config.toml (SPEC 6.2).
//
// Only the small TOML subset the file needs is supported: comments and
// top-level `key = "string"` pairs. That avoids a TOML dependency.
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Config is the client configuration.
type Config struct {
	ProjectID      string // Reown / WalletConnect project ID
	DefaultAccount string
	ReleaseBaseURL string
	Wallet         string // "", WalletConnect or Browser
}

// Wallet kinds: how wssh reaches the wallet.
const (
	WalletConnect = "walletconnect" // WalletConnect session (QR code)
	Browser       = "browser"       // browser page on 127.0.0.1 (NEAR, Solana extensions)
)

// Dir returns the configuration directory: $XDG_CONFIG_HOME/wssh or
// ~/.config/wssh.
func Dir() (string, error) {
	if x := os.Getenv("XDG_CONFIG_HOME"); x != "" && filepath.IsAbs(x) {
		return filepath.Join(x, "wssh"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "wssh"), nil
}

// EnsureDir creates the configuration directory with mode 0700 and tightens
// an existing one.
func EnsureDir() (string, error) {
	d, err := Dir()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(d, 0o700); err != nil {
		return "", err
	}
	if err := os.Chmod(d, 0o700); err != nil {
		return "", err
	}
	return d, nil
}

// Load reads config.toml from Dir (a missing file is an empty config) and
// applies WSSH_PROJECT_ID from the environment.
func Load() (*Config, error) {
	d, err := Dir()
	if err != nil {
		return nil, err
	}
	c := &Config{}
	data, err := os.ReadFile(filepath.Join(d, "config.toml"))
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if c, err = Parse(data); err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Join(d, "config.toml"), err)
		}
	}
	if v := os.Getenv("WSSH_PROJECT_ID"); v != "" {
		c.ProjectID = v
	}
	return c, nil
}

// Parse parses the TOML subset.
func Parse(data []byte) (*Config, error) {
	c := &Config{}
	seen := map[string]bool{}
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, rest, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: expected key = \"value\"", i+1)
		}
		key = strings.TrimSpace(key)
		val, err := parseString(strings.TrimSpace(rest))
		if err != nil {
			return nil, fmt.Errorf("line %d: %s: %w", i+1, key, err)
		}
		if seen[key] {
			return nil, fmt.Errorf("line %d: duplicate key %q", i+1, key)
		}
		seen[key] = true
		switch key {
		case "project_id":
			c.ProjectID = val
		case "default_account":
			c.DefaultAccount = val
		case "release_base_url":
			if !strings.HasPrefix(val, "https://") && !strings.HasPrefix(val, "http://") {
				return nil, fmt.Errorf("line %d: release_base_url must start with https:// or http://", i+1)
			}
			c.ReleaseBaseURL = strings.TrimRight(val, "/")
		case "wallet":
			if val != WalletConnect && val != Browser {
				return nil, fmt.Errorf("line %d: wallet must be %q or %q", i+1, WalletConnect, Browser)
			}
			c.Wallet = val
		default:
			return nil, fmt.Errorf("line %d: unknown key %q", i+1, key)
		}
	}
	return c, nil
}

// parseString parses a basic TOML string followed by an optional comment.
func parseString(s string) (string, error) {
	if !strings.HasPrefix(s, `"`) {
		return "", errors.New(`value must be a "quoted string"`)
	}
	end := 1
	for ; end < len(s); end++ {
		if s[end] == '\\' {
			end++
			continue
		}
		if s[end] == '"' {
			break
		}
	}
	if end >= len(s) {
		return "", errors.New("unterminated string")
	}
	val, err := strconv.Unquote(s[:end+1])
	if err != nil {
		return "", errors.New("bad escape in string")
	}
	tail := strings.TrimSpace(s[end+1:])
	if tail != "" && !strings.HasPrefix(tail, "#") {
		return "", errors.New("unexpected text after the value")
	}
	return val, nil
}
