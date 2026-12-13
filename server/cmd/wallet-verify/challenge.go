package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/lomaster1/wssh/server/internal/config"
	"github.com/lomaster1/wssh/server/internal/pamio"
	"github.com/lomaster1/wssh/server/internal/syslog"
	"github.com/lomaster1/wssh/shared/account"
	"github.com/lomaster1/wssh/shared/chains"
	"github.com/lomaster1/wssh/shared/proto"
)

// randRead is replaced in tests.
var randRead = rand.Read

// newChallenge builds the server-flow message (SPEC 4.4): the first server
// name, our host key, PAM_USER, the current UTC time and a random nonce.
func (e *env) newChallenge(cfg *config.Config, user string) ([]byte, error) {
	var n [32]byte
	if _, err := randRead(n[:]); err != nil {
		return nil, err
	}
	m := proto.Message{
		Flow:   proto.FlowServer,
		Server: cfg.ServerNames[0],
		Host:   cfg.HostFingerprint,
		User:   user,
		TS:     e.now().UTC().Unix(),
		Nonce:  hex.EncodeToString(n[:]),
	}
	return m.Marshal()
}

// cmdChallenge prints a challenge on stdout. Nothing is stored: pam_wssh
// keeps it and hands it back to verify-challenge.
func (e *env) cmdChallenge(opts options, stdout io.Writer) error {
	fields := syslog.Fields{"flow": "server"}
	pe, err := pamio.ReadEnv(e.getenv)
	fields["rhost"] = pe.RHost
	if err != nil {
		fields["result"], fields["reason"] = "deny", "PAM_USER missing or invalid"
		e.log.Warning(fields)
		return err
	}
	fields["user"] = pe.User
	cfg, err := config.Load(opts.config)
	if err == nil {
		var msg []byte
		if msg, err = e.newChallenge(cfg, pe.User); err == nil {
			_, err = stdout.Write(msg)
			return err
		}
	}
	fields["result"], fields["reason"] = "deny", fmt.Sprintf("challenge: %v", err)
	e.log.Warning(fields)
	return err
}

// readChallengeInput splits verify-challenge's stdin: line 1 is
// base64url(challenge), line 2 the response, nothing else.
func readChallengeInput(r io.Reader) (string, string, error) {
	in, err := pamio.ReadInput(r)
	if err != nil {
		return "", "", err
	}
	c, resp, ok := strings.Cut(in, "\n")
	if !ok || strings.ContainsAny(resp, "\n") {
		return "", "", errors.New("want exactly two lines")
	}
	return strings.TrimSuffix(c, "\r"), resp, nil
}

// verifyServer runs the server-flow checks of SPEC 4.4, strictly in order,
// and returns the allowed account. How the signature was made goes to
// fields["sig"].
func (e *env) verifyServer(cfg *config.Config, user, encoded, response string, fields syslog.Fields) (account.ID, error) {
	// 1. Both lines, lengths.
	if len(response) > proto.MaxResponseLen {
		return account.ID{}, deny("malformed response")
	}
	msg, err := proto.DecodeChallenge(encoded)
	if err != nil {
		return account.ID{}, deny("malformed challenge")
	}
	// 2. A canonical v1 server-flow message for this server and user
	// (defense in depth if the module is compromised).
	m, err := proto.ParseMessage(msg)
	if err != nil {
		return account.ID{}, deny("malformed challenge")
	}
	if m.Flow != proto.FlowServer {
		return account.ID{}, deny("challenge is not for the server flow")
	}
	if m.Host != cfg.HostFingerprint {
		return account.ID{}, deny("challenge is for another host key")
	}
	if !cfg.HasServerName(m.Server) {
		return account.ID{}, deny("challenge server %q is not in server_names", m.Server)
	}
	if m.User != user {
		return account.ID{}, deny("challenge is for another user")
	}
	// 3. Age: 0 <= now - ts <= challenge_ttl, UTC Unix seconds.
	age := e.now().UTC().Unix() - m.TS
	if age < 0 {
		return account.ID{}, deny("challenge from the future (%ds); check the clock", -age)
	}
	if age > cfg.ChallengeTTL {
		return account.ID{}, deny("challenge expired (%ds old, challenge_ttl %ds)", age, cfg.ChallengeTTL)
	}
	// 4. Response, namespace.
	r, err := proto.ParseResponse(response)
	if errors.Is(err, proto.ErrUnsupportedNamespace) {
		return account.ID{}, deny("unsupported namespace")
	}
	if err != nil {
		return account.ID{}, deny("malformed response")
	}
	id := account.ID{Namespace: r.Namespace, Account: r.Account}
	if r.Extra != "" {
		fields["key"] = "ed25519:" + r.Extra
	}
	// 5. Signature over the challenge bytes as they are.
	sigfmt, err := chains.Verify(id, msg, r.Signature, r.Extra)
	if err != nil {
		return id, deny("bad signature (signed another challenge, or wrong account)")
	}
	fields["sig"] = sigfmt
	// 6. Allowlist.
	if err := checkAllowlist(e, cfg, user, id, r.Extra); err != nil {
		return id, err
	}
	// 7. Replay, last.
	if err := e.useOnce(cfg, msg); err != nil {
		return id, err
	}
	return id, nil
}

func (e *env) cmdVerifyChallenge(opts options, stdin io.Reader) error {
	fields := syslog.Fields{"flow": "server"}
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
		c, resp, err := readChallengeInput(stdin)
		if err != nil {
			return account.ID{}, deny("malformed input: %v", err)
		}
		return e.verifyServer(cfg, pe.User, c, resp, fields)
	}()
	if err != nil {
		fields["result"], fields["reason"] = "deny", err.Error()
		if id.Account != "" {
			fields["account"] = id.String()
		}
		e.log.Warning(fields)
		return err
	}
	fields["result"], fields["account"] = "allow", id.String()
	e.log.Info(fields)
	return nil
}
