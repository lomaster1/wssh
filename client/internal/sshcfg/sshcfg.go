// Package sshcfg resolves the effective destination with `ssh -G`, finds the
// ed25519 host key in known_hosts with `ssh-keygen -F` and computes its
// SHA256 fingerprint (SPEC 6.3). It never trusts ssh-keyscan.
package sshcfg

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Dest is the effective destination as ssh itself resolves it.
type Dest struct {
	Hostname     string
	Port         int
	User         string
	HostKeyAlias string
	KnownHosts   []string // user and global known_hosts files, in ssh's order
}

// Runner runs a command and returns its stdout; replaced in tests.
var Runner = func(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return out, fmt.Errorf("%s: %w: %s", name, err, msg)
		}
		return out, fmt.Errorf("%s: %w", name, err)
	}
	return out, nil
}

const cmdTimeout = 10 * time.Second

// Resolve runs `ssh -G <args>` with the user's own ssh arguments.
func Resolve(args []string) (Dest, error) {
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()
	out, err := Runner(ctx, "ssh", append([]string{"-G"}, args...)...)
	if err != nil {
		return Dest{}, fmt.Errorf("cannot resolve the destination with ssh -G: %w", err)
	}
	return parseG(out)
}

func parseG(out []byte) (Dest, error) {
	d := Dest{Port: 22}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		key, val, ok := strings.Cut(sc.Text(), " ")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		switch strings.ToLower(key) {
		case "hostname":
			d.Hostname = val
		case "port":
			p, err := strconv.Atoi(val)
			if err != nil || p < 1 || p > 65535 {
				return d, fmt.Errorf("ssh -G printed a bad port %q", val)
			}
			d.Port = p
		case "user":
			d.User = val
		case "hostkeyalias":
			if val != "none" {
				d.HostKeyAlias = val
			}
		case "userknownhostsfile", "globalknownhostsfile":
			for f := range strings.FieldsSeq(val) {
				if f != "none" && f != "/dev/null" {
					d.KnownHosts = append(d.KnownHosts, expandHome(f))
				}
			}
		}
	}
	if d.Hostname == "" || d.User == "" {
		return d, errors.New("ssh -G did not print hostname and user")
	}
	return d, nil
}

func expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, strings.TrimPrefix(p, "~"))
		}
	}
	return p
}

// LookupName is the known_hosts name of the destination: HostKeyAlias if
// set, otherwise the hostname, as [host]:port for a port other than 22.
func (d Dest) LookupName() string {
	name := d.Hostname
	if d.HostKeyAlias != "" {
		name = d.HostKeyAlias
	}
	if d.Port != 22 {
		return "[" + name + "]:" + strconv.Itoa(d.Port)
	}
	return name
}

// ErrNoEd25519 means known_hosts has no ed25519 key for the destination.
var ErrNoEd25519 = errors.New("no ssh-ed25519 host key in known_hosts")

// Fingerprint finds the destination's ed25519 host key in its known_hosts
// files with `ssh-keygen -F` and returns the SHA256 fingerprint.
func Fingerprint(d Dest) (string, error) {
	name := d.LookupName()
	var found []ssh.PublicKey
	for _, file := range d.KnownHosts {
		if _, err := os.Stat(file); err != nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
		out, err := Runner(ctx, "ssh-keygen", "-F", name, "-f", file)
		cancel()
		if err != nil {
			// ssh-keygen -F exits 1 when the host is not found.
			var ee *exec.ExitError
			if errors.As(err, &ee) && ee.ExitCode() == 1 {
				continue
			}
			if len(out) == 0 {
				continue
			}
		}
		found = append(found, ed25519Keys(out)...)
	}
	if len(found) == 0 {
		return "", fmt.Errorf("%w for %s.\n"+
			"Connect once with plain ssh so the key is recorded, checking the fingerprint:\n"+
			"  ssh -o HostKeyAlgorithms=ssh-ed25519 %s\n"+
			"or pass --hostkey-fingerprint SHA256:… obtained from the server admin (ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub)",
			ErrNoEd25519, name, d.Hostname)
	}
	fp := ssh.FingerprintSHA256(found[0])
	for _, k := range found[1:] {
		if ssh.FingerprintSHA256(k) != fp {
			return "", fmt.Errorf("known_hosts has several different ssh-ed25519 keys for %s; remove the stale one with ssh-keygen -R %s", name, name)
		}
	}
	return fp, nil
}

// ed25519Keys extracts ssh-ed25519 keys from `ssh-keygen -F` output, skipping
// comments and marker lines (@revoked, @cert-authority).
func ed25519Keys(out []byte) []ssh.PublicKey {
	var keys []ssh.PublicKey
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "@") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 3 || f[1] != ssh.KeyAlgoED25519 {
			continue
		}
		k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.Join(f[1:], " ")))
		if err != nil || k.Type() != ssh.KeyAlgoED25519 {
			continue
		}
		keys = append(keys, k)
	}
	return keys
}
