// Command wallet-verify is the server-side verifier of wssh logins. It runs as
// root inside sshd's PAM stack, never uses the network, and exits 0 only when
// a login is allowed.
//
// Usage:
//
//	wallet-verify [--config=PATH] verify            # client flow, token on stdin (pam_exec)
//	wallet-verify [--config=PATH] challenge         # server flow, prints a challenge (pam_wssh.so)
//	wallet-verify [--config=PATH] verify-challenge  # server flow, challenge + response on stdin
//	wallet-verify [--config=PATH] check-config      # validate the configuration (install.sh)
//	wallet-verify --version
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/lomaster1/wssh/shared/proto"
)

// version is set at build time with -ldflags "-X main.version=…".
var version = "dev"

const defaultConfig = "/etc/wssh/wssh.conf"

// Exit codes. Anything other than exitOK denies the login.
const (
	exitOK     = 0
	exitDenied = 1
	exitUsage  = 2
)

var errNotImplemented = errors.New("not implemented yet")

type options struct {
	config string
	cmd    string
}

func parseArgs(args []string) (options, error) {
	opts := options{config: defaultConfig}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--config" || a == "-config":
			if i+1 >= len(args) {
				return opts, errors.New("--config needs a value")
			}
			i++
			opts.config = args[i]
		case strings.HasPrefix(a, "--config="):
			opts.config = strings.TrimPrefix(a, "--config=")
		case strings.HasPrefix(a, "-"):
			return opts, fmt.Errorf("unknown flag %q", a)
		default:
			if opts.cmd != "" {
				return opts, fmt.Errorf("unexpected argument %q", a)
			}
			opts.cmd = a
		}
	}
	if opts.config == "" {
		return opts, errors.New("--config must not be empty")
	}
	if opts.cmd == "" {
		return opts, errors.New("missing subcommand")
	}
	return opts, nil
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "--version" || args[0] == "version") {
		fmt.Fprintf(stdout, "wallet-verify %s (%s)\n", version, proto.Header)
		return exitOK
	}
	opts, err := parseArgs(args)
	if err != nil {
		fmt.Fprintf(stderr, "wallet-verify: %v\nusage: wallet-verify [--config=PATH] verify|challenge|verify-challenge|check-config\n", err)
		return exitUsage
	}
	var cmdErr error
	switch opts.cmd {
	case "verify":
		cmdErr = cmdVerify(opts, stdin)
	case "challenge":
		cmdErr = cmdChallenge(opts, stdout)
	case "verify-challenge":
		cmdErr = cmdVerifyChallenge(opts, stdin)
	case "check-config":
		cmdErr = cmdCheckConfig(opts)
	default:
		fmt.Fprintf(stderr, "wallet-verify: unknown subcommand %q\n", opts.cmd)
		return exitUsage
	}
	if cmdErr != nil {
		fmt.Fprintf(stderr, "wallet-verify %s: %v\n", opts.cmd, cmdErr)
		return exitDenied
	}
	return exitOK
}

// Stage 1a.
func cmdVerify(options, io.Reader) error { return errNotImplemented }

// Stage 1a.
func cmdCheckConfig(options) error { return errNotImplemented }

// Stage 1b.
func cmdChallenge(options, io.Writer) error { return errNotImplemented }

// Stage 1b.
func cmdVerifyChallenge(options, io.Reader) error { return errNotImplemented }

func main() {
	code := exitDenied
	func() {
		// A panic must never turn into an allowed login.
		defer func() {
			if r := recover(); r != nil {
				fmt.Fprintln(os.Stderr, "wallet-verify: internal error")
				code = exitDenied
			}
		}()
		code = run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	}()
	os.Exit(code)
}
