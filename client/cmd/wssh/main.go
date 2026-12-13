// Command wssh logs in over SSH, confirming the login with a signature from a
// crypto wallet over WalletConnect or, for NEAR and Solana browser wallets,
// through a page on 127.0.0.1. It wraps the system ssh.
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
//	--account NS:ACCOUNT            account to sign with (eip155:0x…, solana:<base58>, near:<id>)
//	--wallet walletconnect|browser  how to reach the wallet (default: config, browser for near)
//	--hostkey-fingerprint SHA256:… override the known_hosts fingerprint
//	--timeout 120s                 how long to wait for the signature
package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/lomaster1/wssh/client/internal/askpass"
	"github.com/lomaster1/wssh/client/internal/config"
	"github.com/lomaster1/wssh/client/internal/devsigner"
	"github.com/lomaster1/wssh/shared/proto"
)

// Set at build time with -ldflags "-X main.version=… -X main.releaseBaseURL=…".
var (
	version        = "dev"
	releaseBaseURL = "https://github.com/lomaster1/wssh/releases/download"
)

const defaultTimeout = 120 * time.Second

type globalFlags struct {
	account     string
	fingerprint string
	timeout     time.Duration
	wallet      string // "", config.WalletConnect or config.Browser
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
		case "--account", "--hostkey-fingerprint", "--timeout", "--wallet":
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
		case "--wallet":
			if val != config.WalletConnect && val != config.Browser {
				return g, nil, fmt.Errorf("--wallet: %q is not %s or %s", val, config.WalletConnect, config.Browser)
			}
			g.wallet = val
		}
	}
	return g, args[i:], nil
}

const usage = `usage:
  wssh pair                      connect a wallet (QR code in the terminal; with --wallet browser:
                                 pick a NEAR or Solana browser wallet and print the install command)
  wssh accounts                  list connected accounts
  wssh install-cmd [options]     print the server install command (see --help)
  wssh unpair                    drop the wallet session
  wssh show-fingerprint HOST     show the host key fingerprint that will be signed
  wssh [--account ID] [--wallet walletconnect|browser] [--hostkey-fingerprint FP] [--timeout D]
       [ssh options] [user@]host [command]
`

// app carries the process's standard streams.
type app struct {
	stdout, stderr io.Writer
}

func (a *app) run(args []string) int {
	// Child mode: ssh runs us as SSH_ASKPASS with the prompt in argv[1].
	if os.Getenv(askpass.EnvMode) == "1" {
		return runAskpass(args, a.stdout, a.stderr)
	}
	if devsigner.Enabled && len(args) == 1 && args[0] == "devsigner-sign" {
		return devsigner.SignStdin(os.Stdin, a.stdout)
	}
	if len(args) == 1 {
		switch args[0] {
		case "--version", "version":
			fmt.Fprintf(a.stdout, "wssh %s (%s)\n", version, proto.Header)
			if devsigner.Enabled {
				fmt.Fprintln(a.stdout, "WARNING: devsigner test build, never use it with real servers")
			}
			return 0
		case "--help", "-h", "help":
			fmt.Fprint(a.stdout, usage)
			return 0
		}
	}
	g, rest, err := parseGlobal(args)
	if err != nil {
		fmt.Fprintf(a.stderr, "wssh: %v\n", err)
		return 2
	}
	if len(rest) == 0 {
		fmt.Fprint(a.stderr, usage)
		return 2
	}
	cmd := rest[0]
	if g.loginOnly {
		cmd = ""
	}
	var cmdErr error
	switch cmd {
	case "pair":
		cmdErr = a.cmdPair(g, rest[1:])
	case "accounts":
		cmdErr = a.cmdAccounts(g, rest[1:])
	case "install-cmd":
		cmdErr = a.cmdInstallCmd(g, rest[1:])
	case "unpair":
		cmdErr = a.cmdUnpair(g, rest[1:])
	case "show-fingerprint":
		cmdErr = a.cmdShowFingerprint(g, rest[1:])
	default:
		code, err := a.cmdLogin(g, rest)
		if err != nil {
			fmt.Fprintf(a.stderr, "wssh: %v\n", err)
			return 255 // like ssh when it cannot connect
		}
		return code
	}
	if cmdErr != nil {
		fmt.Fprintf(a.stderr, "wssh: %v\n", cmdErr)
		return 1
	}
	return 0
}

// runAskpass is the SSH_ASKPASS child: it prints the answer for wssh's own
// prompts and exits 1 without output for anything else (key passphrases,
// host key questions), so ssh carries on as if no answer was given.
func runAskpass(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		return 1
	}
	resp, err := askpass.Ask(args[0], os.Getenv)
	if err != nil {
		if err != askpass.ErrNotOurs {
			// ssh passes askpass stderr through to the user.
			fmt.Fprintf(stderr, "wssh: %v\n", err)
		}
		return 1
	}
	fmt.Fprintln(stdout, resp)
	return 0
}

func main() {
	a := &app{stdout: os.Stdout, stderr: os.Stderr}
	os.Exit(a.run(os.Args[1:]))
}
