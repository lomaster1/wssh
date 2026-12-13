// Package installcmd prints the server install command with the paired
// wallet addresses filled in (SPEC 6.8).
package installcmd

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/lomaster1/wssh/shared/account"
	"github.com/lomaster1/wssh/shared/chains/near"
	"github.com/lomaster1/wssh/shared/chains/solana"
	"github.com/lomaster1/wssh/shared/proto"
)

// Placeholder is used when --breakglass-user is missing for 2fa/wallet.
// install.sh refuses it explicitly.
const Placeholder = "CHANGE_ME"

// Address is an allowlist entry: an account, and for namespaces that bind
// a key to the account (NEAR) the base58 ed25519 public key.
type Address struct {
	ID  account.ID
	Key string
}

// String is the allowlist form, e.g. "near:alice.near ed25519:<key>".
func (a Address) String() string {
	if a.Key == "" {
		return a.ID.String()
	}
	return a.ID.String() + " " + near.KeyPrefix + a.Key
}

// Addresses wraps accounts without keys.
func Addresses(ids ...account.ID) []Address {
	out := make([]Address, len(ids))
	for i, id := range ids {
		out[i] = Address{ID: id}
	}
	return out
}

// Options describe the command to print.
type Options struct {
	BaseURL    string // release base URL, e.g. https://github.com/org/wssh/releases/download
	Version    string // client version; the URL is pinned to it
	User       string // server login whose allowlist is filled
	Addresses  []Address
	Auth       string // 2fa | wallet | either
	Flow       string // "" (install.sh default) | client | server
	Breakglass string
	AddOnly    bool
	Inspect    bool
}

var (
	versionRe = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}$`)
	safeRe    = regexp.MustCompile(`^[A-Za-z0-9@%_+=:,./-]+$`)
)

// Quote quotes s for a POSIX shell. Values that need no quoting are
// returned as is.
func Quote(s string) string {
	if safeRe.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// Build returns the command for stdout and warnings for stderr.
func Build(o Options) (string, []string, error) {
	var warnings []string
	if !strings.HasPrefix(o.BaseURL, "https://") && !strings.HasPrefix(o.BaseURL, "http://") {
		return "", nil, fmt.Errorf("release base URL %q must start with https://", o.BaseURL)
	}
	if !versionRe.MatchString(o.Version) {
		return "", nil, fmt.Errorf("bad version %q", o.Version)
	}
	if o.Version == "dev" || strings.HasSuffix(o.Version, "-dirty") {
		warnings = append(warnings, fmt.Sprintf("this wssh is a development build (%s); no release with that version exists, so the URL will not work", o.Version))
	}
	user, ok := proto.NormalizeUser(o.User)
	if !ok {
		return "", nil, fmt.Errorf("server login %q is not a valid POSIX user name; pass --user NAME", o.User)
	}
	if len(o.Addresses) == 0 {
		return "", nil, errors.New("no wallet address to add")
	}
	addrs := make([]string, 0, len(o.Addresses))
	for _, a := range o.Addresses {
		id, err := account.Normalize(a.ID.Namespace, a.ID.Account)
		if err != nil {
			return "", nil, fmt.Errorf("address %s: %w", a.ID, err)
		}
		n := Address{ID: id}
		switch {
		case account.NeedsKey(id.Namespace):
			k, err := near.ParsePublicKey(a.Key)
			if err != nil {
				return "", nil, fmt.Errorf("address %s needs its ed25519 public key: %w", id, err)
			}
			n.Key = solana.EncodeBase58(k)
		case a.Key != "":
			return "", nil, fmt.Errorf("address %s takes no key", id)
		}
		addrs = append(addrs, n.String())
	}

	var args []string
	if o.AddOnly {
		for _, a := range addrs {
			args = append(args, "--add-address", user, a)
		}
	} else {
		switch o.Auth {
		case "2fa", "wallet", "either":
		default:
			return "", nil, fmt.Errorf("--auth must be 2fa, wallet or either, not %q", o.Auth)
		}
		args = append(args, "--auth", o.Auth)
		switch o.Flow {
		case "":
		case "client", "server":
			args = append(args, "--flow", o.Flow)
		default:
			return "", nil, fmt.Errorf("--flow must be client or server, not %q", o.Flow)
		}
		if o.Auth == "wallet" && o.Flow == "client" {
			warnings = append(warnings, "--auth wallet --flow client is open to phishing; install.sh refuses it unless you add --force-weak yourself (see SECURITY.md)")
		}
		bg := o.Breakglass
		if bg == "" && o.Auth != "either" {
			bg = Placeholder
			warnings = append(warnings, "no --breakglass-user given: replace CHANGE_ME with an existing server user who logs in with an SSH key only, otherwise install.sh refuses to run")
		}
		if bg != "" {
			if bg != Placeholder {
				var ok bool
				if bg, ok = proto.NormalizeUser(bg); !ok {
					return "", nil, fmt.Errorf("--breakglass-user %q is not a valid POSIX user name", o.Breakglass)
				}
			}
			args = append(args, "--breakglass-user", bg)
		}
		args = append(args, "--user", user)
		for _, a := range addrs {
			args = append(args, "--address", a)
		}
	}

	url := strings.TrimRight(o.BaseURL, "/") + "/" + o.Version + "/install.sh"
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = Quote(a)
	}
	argLines := wrapArgs(quoted)

	var b strings.Builder
	if o.Inspect {
		fmt.Fprintf(&b, "curl -fsSLO %s\n", Quote(url))
		b.WriteString("less install.sh\n")
		b.WriteString("sudo bash install.sh " + strings.Join(argLines, " \\\n  ") + "\n")
	} else {
		fmt.Fprintf(&b, "curl -fsSL %s | sudo bash -s -- \\\n  %s\n", Quote(url), strings.Join(argLines, " \\\n  "))
	}
	return b.String(), warnings, nil
}

// wrapArgs groups the arguments into lines: options with their values stay
// together, the allowlist part goes on its own line.
func wrapArgs(args []string) []string {
	var lines []string
	var cur []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--user" || a == "--add-address" {
			if len(cur) > 0 {
				lines = append(lines, strings.Join(cur, " "))
				cur = nil
			}
		}
		cur = append(cur, a)
	}
	if len(cur) > 0 {
		lines = append(lines, strings.Join(cur, " "))
	}
	return lines
}
