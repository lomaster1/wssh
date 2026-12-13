package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/lomaster1/wssh/server/internal/allowlist"
	"github.com/lomaster1/wssh/server/internal/config"
	"github.com/lomaster1/wssh/server/internal/pamio"
	"github.com/lomaster1/wssh/server/internal/replay"
	"github.com/lomaster1/wssh/server/internal/syslog"
	"github.com/lomaster1/wssh/shared/account"
	"github.com/lomaster1/wssh/shared/chains"
	"github.com/lomaster1/wssh/shared/proto"
)

// env holds everything a subcommand needs from the outside world, so tests
// can replace it.
type env struct {
	now    func() time.Time
	getenv func(string) string
	log    *syslog.Logger
}

func defaultEnv() *env {
	return &env{now: time.Now, getenv: os.Getenv, log: syslog.New("wallet-verify")}
}

// denial is a refused login: reason goes to syslog and stderr. It never
// contains the token, the signature or the message.
type denial struct{ reason string }

func (d *denial) Error() string { return d.reason }

func deny(format string, args ...any) error {
	return &denial{reason: fmt.Sprintf(format, args...)}
}

// verifyClient runs the client-flow checks of SPEC 4.3, strictly in order,
// and returns the allowed account. How the signature was made goes to
// fields["sig"].
func (e *env) verifyClient(cfg *config.Config, user, input string, fields syslog.Fields) (account.ID, error) {
	// 1-2. Length, parse, supported namespace.
	tok, err := proto.ParseToken(input)
	if errors.Is(err, proto.ErrUnsupportedNamespace) {
		return account.ID{}, deny("unsupported namespace")
	}
	if err != nil {
		return account.ID{}, deny("malformed token")
	}
	id := account.ID{Namespace: tok.Namespace, Account: tok.Account}
	if tok.Extra != "" {
		fields["key"] = "ed25519:" + tok.Extra
	}
	// 3. Server name.
	if !cfg.HasServerName(tok.Server) {
		return id, deny("server name %q is not in server_names", tok.Server)
	}
	// 4. Time window, UTC Unix seconds.
	now := e.now().UTC().Unix()
	if d := now - tok.TS; d > cfg.MaxSkew || d < -cfg.MaxSkew {
		return id, deny("timestamp outside max_skew (%ds off); check clock sync (NTP) on client and server", d)
	}
	// 5. Rebuild the message from our own fingerprint and user.
	msg, err := tok.Message(cfg.HostFingerprint, user).Marshal()
	if err != nil {
		return id, deny("cannot rebuild message")
	}
	// 6. Signature.
	sigfmt, err := chains.Verify(id, msg, tok.Signature, tok.Extra)
	if err != nil {
		return id, deny("bad signature (wrong host key, server name, user, or account)")
	}
	fields["sig"] = sigfmt
	// 7. Allowlist.
	if err := checkAllowlist(e, cfg, user, id, tok.Extra); err != nil {
		return id, err
	}
	// 8. Replay, last: only allowed users can create cache entries.
	if err := e.useOnce(cfg, msg); err != nil {
		return id, err
	}
	return id, nil
}

// checkAllowlist checks id (and for NEAR its key) against the user's list.
func checkAllowlist(e *env, cfg *config.Config, user string, id account.ID, key string) error {
	l, err := allowlist.Load(user, cfg.Allowlist)
	if err != nil {
		return deny("allowlist: %v", err)
	}
	for _, w := range l.Warnings {
		e.log.Warning(syslog.Fields{"user": user, "allowlist": w})
	}
	if !l.Allows(id, key) {
		if key != "" {
			return deny("account %s with key ed25519:%s is not in the allowlist of %s", id, key, user)
		}
		return deny("account %s is not in the allowlist of %s", id, user)
	}
	return nil
}

func (e *env) useOnce(cfg *config.Config, msg []byte) error {
	window := max(cfg.MaxSkew, cfg.ChallengeTTL)
	c := &replay.Cache{Dir: cfg.ReplayDir, MaxAge: time.Duration(2*window) * time.Second, Now: e.now}
	err := c.Use(msg)
	if errors.Is(err, replay.ErrReplay) {
		return deny("replayed message")
	}
	if err != nil {
		return deny("replay cache: %v", err)
	}
	return nil
}

func (e *env) cmdVerify(opts options, stdin io.Reader) error {
	fields := syslog.Fields{"flow": "client"}
	pe, err := pamio.ReadEnv(e.getenv)
	fields["rhost"] = pe.RHost
	if err != nil {
		fields["result"], fields["reason"] = "deny", "PAM_USER missing or invalid"
		e.log.Warning(fields)
		return err
	}
	fields["user"] = pe.User
	id, err := func() (account.ID, error) {
		cfg, err := config.Load(opts.config)
		if err != nil {
			return account.ID{}, deny("config: %v", err)
		}
		input, err := pamio.ReadInput(stdin)
		if err != nil {
			return account.ID{}, deny("malformed token")
		}
		return e.verifyClient(cfg, pe.User, input, fields)
	}()
	if err != nil {
		fields["result"], fields["reason"] = "deny", err.Error()
		e.log.Warning(fields)
		return err
	}
	fields["result"], fields["account"] = "allow", id.String()
	e.log.Info(fields)
	return nil
}

func (e *env) cmdCheckConfig(opts options, stdout io.Writer) error {
	cfg, err := config.Load(opts.config)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "config OK: server_names=%v host=%s max_skew=%d challenge_ttl=%d replay_dir=%s allowlist=~/%s\n",
		cfg.ServerNames, cfg.HostFingerprint, cfg.MaxSkew, cfg.ChallengeTTL, cfg.ReplayDir, cfg.Allowlist)
	return nil
}
