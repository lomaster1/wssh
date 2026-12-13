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
	"github.com/lomaster1/wssh/client/internal/challenge"
	"github.com/lomaster1/wssh/client/internal/config"
	"github.com/lomaster1/wssh/client/internal/devsigner"
	"github.com/lomaster1/wssh/client/internal/sshcfg"
	"github.com/lomaster1/wssh/shared/account"
	"github.com/lomaster1/wssh/shared/chains"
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

// signChecked has the wallet sign msg, normalizes the signature (and for
// NEAR the key) and checks it locally with the server's code before anything
// is sent. A zero id lets the wallet choose the account; the account that
// signed is returned.
func (a *app) signChecked(ctx context.Context, w wallet, id account.ID, msg []byte) (account.ID, string, string, error) {
	s, err := w.Sign(ctx, id, msg)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return id, "", "", errors.New("timed out waiting for the wallet signature (see --timeout)")
		}
		return id, "", "", fmt.Errorf("wallet: %w", err)
	}
	got := s.ID
	if got.Namespace == "" {
		got = id
	}
	if id.Namespace != "" && got != id {
		return id, "", "", fmt.Errorf("the wallet signed with %s, not %s", got, id)
	}
	sig, err := normalizeSignature(got.Namespace, s.Sig)
	if err != nil {
		return got, "", "", err
	}
	key := ""
	if account.NeedsKey(got.Namespace) {
		if key, err = normalizeNEARKey(s.Key); err != nil {
			return got, "", "", err
		}
	}
	if _, err := chains.Verify(got, msg, sig, key); err != nil {
		return got, "", "", fmt.Errorf("the wallet's signature does not verify for %s; is the right account selected in the wallet?", got)
	}
	if key != "" {
		fmt.Fprintf(a.stderr, "wssh: signed by %s with key ed25519:%s\n", got, key)
	}
	return got, sig, key, nil
}

// describe names the signer in progress lines.
func describe(id account.ID) string {
	if id.Namespace == "" {
		return "the account you choose in the browser"
	}
	return id.String()
}

// clientToken composes the client-flow message, has the wallet sign it and
// returns the token (SPEC 2.3 step 5).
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
	fmt.Fprintf(a.stderr, "wssh: logging in to %s as %s; signature request sent to the wallet (%s)…\n", t.server, t.user, describe(id))
	got, sig, key, err := a.signChecked(ctx, w, id, msg)
	if err != nil {
		return "", err
	}
	tok := proto.Token{Namespace: got.Namespace, Account: got.Account, Server: m.Server, TS: m.TS, Nonce: m.Nonce, Signature: sig, Extra: key}.String()
	if _, err := proto.ParseToken(tok); err != nil {
		return "", fmt.Errorf("internal error: built an invalid token: %w", err)
	}
	fmt.Fprintln(a.stderr, "wssh: signed, sending to the server")
	return devsigner.OverrideToken(tok), nil
}

// serverResponse checks the server's challenge (SPEC 6.5), has the wallet
// sign its bytes as they are and returns the response (SPEC 2.4 step 4).
func (a *app) serverResponse(ctx context.Context, w wallet, id account.ID, t target, prompt string) (string, error) {
	msg, err := proto.ExtractChallenge(prompt)
	if err != nil {
		return "", fmt.Errorf("the server sent a malformed challenge prompt: %w", err)
	}
	m, warnings, err := challenge.Check(msg, challenge.Expect{Host: t.host, User: t.user, Server: t.server, Now: time.Now().UTC().Unix()})
	if err != nil {
		return "", err
	}
	for _, w := range warnings {
		fmt.Fprintf(a.stderr, "wssh: warning: %s\n", w)
	}
	fmt.Fprintf(a.stderr, "wssh: logging in to %s as %s; signature request sent to the wallet (%s)…\n", m.Server, m.User, describe(id))
	devsigner.Delay()
	got, sig, key, err := a.signChecked(ctx, w, id, msg)
	if err != nil {
		return "", err
	}
	resp := proto.Response{Namespace: got.Namespace, Account: got.Account, Signature: sig, Extra: key}.String()
	if _, err := proto.ParseResponse(resp); err != nil {
		return "", fmt.Errorf("internal error: built an invalid response: %w", err)
	}
	fmt.Fprintln(a.stderr, "wssh: signed, sending to the server")
	return devsigner.OverrideToken(resp), nil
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
	w, err := openWallet(ctx, cfg, walletKind(g, cfg), true, a.stderr)
	if err != nil {
		return 0, err
	}
	defer w.Close()
	id, err := loginAccount(ctx, w, g.account, cfg.DefaultAccount)
	if err != nil {
		return 0, err
	}

	srv, err := askpass.Listen(func(ctx context.Context, kind askpass.Kind, prompt string) (string, error) {
		switch kind {
		case askpass.KindPassword:
			return a.clientToken(ctx, w, id, t)
		default:
			return a.serverResponse(ctx, w, id, t, prompt)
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
		fmt.Fprintln(a.stderr, "wssh: the login failed after the wallet signed. Check on the server that the address (for NEAR: account and key) is in\n"+
			"      ~/.ssh/authorized_addresses, that this name is in server_names of /etc/wssh/wssh.conf, and that the clocks are in sync (NTP);\n"+
			"      the reason is logged there: journalctl -t wallet-verify -t pam_wssh")
	}
	return code, nil
}
