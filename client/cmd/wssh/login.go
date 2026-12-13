package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"

	"github.com/lomaster1/wssh/client/internal/askpass"
	"github.com/lomaster1/wssh/client/internal/config"
	"github.com/lomaster1/wssh/client/internal/devsigner"
	"github.com/lomaster1/wssh/client/internal/sshcfg"
	"github.com/lomaster1/wssh/shared/account"
	"github.com/lomaster1/wssh/shared/chains/evm"
	"github.com/lomaster1/wssh/shared/proto"
)

// target is what a login signs for.
type target struct {
	server string // ssh -G hostname
	host   string // SHA256 fingerprint from known_hosts
	user   string // normalized ssh -G user
	dest   sshcfg.Dest
}

// resolveTarget runs ssh -G and the known_hosts lookup (SPEC 6.3).
func resolveTarget(g globalFlags, sshArgs []string) (target, error) {
	d, err := sshcfg.Resolve(sshArgs)
	if err != nil {
		return target{}, err
	}
	t := target{server: d.Hostname, dest: d}
	if !proto.ValidServerName(d.Hostname) {
		return t, fmt.Errorf("server name %q cannot be signed: use a DNS name or IPv4 address (letters, digits, '.', '-', '_'; IPv6 literals are not supported)", d.Hostname)
	}
	u, ok := proto.NormalizeUser(d.User)
	if !ok {
		return t, fmt.Errorf("login name %q is not a valid POSIX user name", d.User)
	}
	t.user = u
	if g.fingerprint != "" {
		t.host = g.fingerprint
		return t, nil
	}
	fp, err := sshcfg.Fingerprint(d)
	if err != nil {
		return t, err
	}
	t.host = fp
	return t, nil
}

func randomNonce() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// clientToken composes the client-flow message, has the wallet sign it,
// checks the signature locally and returns the token (SPEC 2.3 step 5).
func (a *app) clientToken(ctx context.Context, w wallet, id account.ID, t target) (string, error) {
	nonce, err := randomNonce()
	if err != nil {
		return "", err
	}
	m := proto.Message{Flow: proto.FlowClient, Server: t.server, Host: t.host, User: t.user,
		TS: time.Now().UTC().Unix(), Nonce: nonce}
	devsigner.Tamper(&m)
	msg, err := m.Marshal()
	if err != nil {
		return "", err
	}
	fmt.Fprintf(a.stderr, "wssh: logging in to %s as %s; signature request sent to the wallet (%s)…\n", t.server, t.user, id)
	raw, err := w.Sign(ctx, id, msg)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return "", errors.New("timed out waiting for the wallet signature (see --timeout)")
		}
		return "", fmt.Errorf("wallet: %w", err)
	}
	sig, err := normalizeSignature(raw)
	if err != nil {
		return "", err
	}
	if err := evm.Verify(msg, sig, id.Account); err != nil {
		return "", fmt.Errorf("the wallet's signature does not verify for %s; is the right account selected in the wallet?", id)
	}
	tok := proto.Token{Namespace: id.Namespace, Account: id.Account, Server: m.Server, TS: m.TS, Nonce: m.Nonce, Signature: sig}.String()
	if _, err := proto.ParseToken(tok); err != nil {
		return "", fmt.Errorf("internal error: built an invalid token: %w", err)
	}
	fmt.Fprintln(a.stderr, "wssh: signed, sending to the server")
	return devsigner.OverrideToken(tok), nil
}

// cmdLogin runs ssh with wssh as its askpass and returns ssh's exit code.
func (a *app) cmdLogin(g globalFlags, sshArgs []string) (int, error) {
	t, err := resolveTarget(g, sshArgs)
	if err != nil {
		return 0, err
	}
	cfg, err := config.Load()
	if err != nil {
		return 0, err
	}
	ctx := context.Background()
	w, err := openWallet(ctx, cfg, true, a.stderr)
	if err != nil {
		return 0, err
	}
	defer w.Close()
	accounts, err := w.Accounts(ctx)
	if err != nil {
		return 0, err
	}
	id, err := chooseAccount(accounts, g.account, cfg.DefaultAccount)
	if err != nil {
		return 0, err
	}

	srv, err := askpass.Listen(func(ctx context.Context, kind askpass.Kind, prompt string) (string, error) {
		switch kind {
		case askpass.KindPassword:
			return a.clientToken(ctx, w, id, t)
		default:
			return "", errors.New("the server uses the server flow (wssh-challenge), which this wssh version does not support yet; update wssh")
		}
	}, g.timeout)
	if err != nil {
		return 0, err
	}
	defer srv.Close()

	exe, err := os.Executable()
	if err != nil {
		return 0, err
	}
	args := append([]string{"-o", "KbdInteractiveAuthentication=yes"}, sshArgs...)
	cmd := exec.Command("ssh", args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = append(os.Environ(), srv.Env(exe)...)

	// ssh shares our terminal and gets Ctrl-C itself; stay alive to clean up
	// and pass other termination signals on.
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigs)
	if err := cmd.Start(); err != nil {
		return 0, fmt.Errorf("cannot run ssh: %w", err)
	}
	done := make(chan struct{})
	go func() {
		for {
			select {
			case s := <-sigs:
				if s != os.Interrupt {
					_ = cmd.Process.Signal(s)
				}
			case <-done:
				return
			}
		}
	}()
	err = cmd.Wait()
	close(done)
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			return 0, err
		}
		code = ee.ExitCode()
		if code < 0 {
			code = 255
		}
	}
	if code == 255 && srv.Handled() {
		fmt.Fprintln(a.stderr, "wssh: the login failed after the wallet signed. Check on the server that the address is in ~/.ssh/authorized_addresses,\n"+
			"      that this name is in server_names of /etc/wssh/wssh.conf, and that both clocks are in sync (NTP);\n"+
			"      the reason is logged there: journalctl -t wallet-verify")
	}
	return code, nil
}
