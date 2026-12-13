// Command wssh logs in over SSH, confirming the login with a signature from a
// crypto wallet over WalletConnect. It wraps the system ssh.
//
//	wssh pair                      connect a wallet
//	wssh accounts                  list connected accounts
//	wssh install-cmd [options]     print the server install command
//	wssh unpair                    drop the wallet session
//	wssh show-fingerprint HOST     show the host key fingerprint that will be signed
//	wssh [wssh flags] [ssh options] [user@]host [command]
//
// wssh flags (before any ssh argument):
//
//	--account eip155:0x…           account to sign with
//	--hostkey-fingerprint SHA256:… override the known_hosts fingerprint
//	--timeout 120s                 how long to wait for the signature
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/lomaster1/wssh/client/internal/devsigner"
	"github.com/lomaster1/wssh/shared/proto"
)

// Set at build time with -ldflags "-X main.version=… -X main.releaseBaseURL=…".
var (
	version = "dev"
	//lint:ignore U1000 used by install-cmd (stage 1a)
	releaseBaseURL = "https://github.com/lomaster1/wssh/releases/download"
)

const defaultTimeout = 120 * time.Second

var errNotImplemented = errors.New("not implemented yet")

type globalFlags struct {
	account     string
	fingerprint string
	timeout     time.Duration
	// loginOnly is set by "--": the rest is ssh arguments even if the first
	// one is named like a subcommand.
	loginOnly bool
}

// parseGlobal consumes wssh's own flags from the front of args and returns
// the rest untouched. The first argument that is not a wssh flag ends parsing,
// so ssh options pass through as they are.
func parseGlobal(args []string) (globalFlags, []string, error) {
	g := globalFlags{timeout: defaultTimeout}
	i := 0
	for ; i < len(args); i++ {
		name, val, hasVal := strings.Cut(args[i], "=")
		switch name {
		case "--account", "--hostkey-fingerprint", "--timeout":
		case "--":
			g.loginOnly = true
			return g, args[i+1:], nil
		default:
			return g, args[i:], nil
		}
		if !hasVal {
			if i+1 >= len(args) {
				return g, nil, fmt.Errorf("%s needs a value", name)
			}
			i++
			val = args[i]
		}
		switch name {
		case "--account":
			g.account = val
		case "--hostkey-fingerprint":
			if !proto.ValidHostFingerprint(val) {
				return g, nil, fmt.Errorf("--hostkey-fingerprint: %q is not a SHA256:… fingerprint as printed by ssh-keygen -lf", val)
			}
			g.fingerprint = val
		case "--timeout":
			d, err := time.ParseDuration(val)
			if err != nil || d <= 0 {
				return g, nil, fmt.Errorf("--timeout: %q is not a positive duration such as 120s", val)
			}
			g.timeout = d
		}
	}
	return g, args[i:], nil
}

const usage = `usage:
  wssh pair                      connect a wallet (QR code in the terminal)
  wssh accounts                  list connected accounts
  wssh install-cmd [options]     print the server install command
  wssh unpair                    drop the wallet session
  wssh show-fingerprint HOST     show the host key fingerprint that will be signed
  wssh [--account ID] [--hostkey-fingerprint FP] [--timeout D] [ssh options] [user@]host [command]
`

func run(args []string, stdout, stderr io.Writer) int {
	// Child mode: ssh runs us as SSH_ASKPASS with the prompt in argv[1].
	if os.Getenv("WSSH_ASKPASS") == "1" {
		return runAskpass(args)
	}
	if len(args) == 1 {
		switch args[0] {
		case "--version", "version":
			fmt.Fprintf(stdout, "wssh %s (%s)\n", version, proto.Header)
			if devsigner.Enabled {
				fmt.Fprintln(stdout, "WARNING: devsigner test build, never use it with real servers")
			}
			return 0
		case "--help", "-h", "help":
			fmt.Fprint(stdout, usage)
			return 0
		}
	}
	g, rest, err := parseGlobal(args)
	if err != nil {
		fmt.Fprintf(stderr, "wssh: %v\n", err)
		return 2
	}
	if len(rest) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	var cmdErr error
	cmd := rest[0]
	if g.loginOnly {
		cmd = ""
	}
	switch cmd {
	case "pair":
		cmdErr = cmdPair(g, rest[1:])
	case "accounts":
		cmdErr = cmdAccounts(g, rest[1:])
	case "install-cmd":
		cmdErr = cmdInstallCmd(g, rest[1:])
	case "unpair":
		cmdErr = cmdUnpair(g, rest[1:])
	case "show-fingerprint":
		cmdErr = cmdShowFingerprint(g, rest[1:])
	default:
		// Exit status of ssh is returned as is once implemented.
		cmdErr = cmdLogin(g, rest)
	}
	if cmdErr != nil {
		fmt.Fprintf(stderr, "wssh: %v\n", cmdErr)
		return 1
	}
	return 0
}

// Stage 1a: askpass child. Until then it answers nothing, so ssh falls back.
func runAskpass([]string) int { return 1 }

// Stage 1a.
func cmdPair(globalFlags, []string) error            { return errNotImplemented }
func cmdAccounts(globalFlags, []string) error        { return errNotImplemented }
func cmdInstallCmd(globalFlags, []string) error      { return errNotImplemented }
func cmdUnpair(globalFlags, []string) error          { return errNotImplemented }
func cmdShowFingerprint(globalFlags, []string) error { return errNotImplemented }
func cmdLogin(globalFlags, []string) error           { return errNotImplemented }

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
