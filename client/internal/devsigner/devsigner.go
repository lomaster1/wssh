//go:build devsigner

package devsigner

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	"github.com/lomaster1/wssh/shared/account"
	"github.com/lomaster1/wssh/shared/chains/evm"
	"github.com/lomaster1/wssh/shared/proto"
)

// Enabled reports whether this binary was built with the devsigner tag.
const Enabled = true

// defaultKey is Hardhat account #0, public knowledge, test use only.
const defaultKey = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"

// Signer signs with a local test key.
type Signer struct{ key *secp256k1.PrivateKey }

// New returns a signer for WSSH_DEVSIGNER_KEY or the default test key.
func New() (*Signer, error) {
	h := os.Getenv("WSSH_DEVSIGNER_KEY")
	if h == "" {
		h = defaultKey
	}
	b, err := hex.DecodeString(strings.TrimPrefix(h, "0x"))
	if err != nil || len(b) != 32 {
		return nil, fmt.Errorf("devsigner: WSSH_DEVSIGNER_KEY must be 32 bytes of hex")
	}
	return &Signer{key: secp256k1.PrivKeyFromBytes(b)}, nil
}

// Accounts returns the single test account.
func (s *Signer) Accounts(context.Context) ([]account.ID, error) {
	return []account.ID{{Namespace: account.NamespaceEIP155, Account: evm.Address(s.key)}}, nil
}

// Sign signs msg with personal_sign semantics.
func (s *Signer) Sign(_ context.Context, id account.ID, msg []byte) (string, error) {
	if id.Account != evm.Address(s.key) {
		return "", fmt.Errorf("devsigner: unknown account %s", id)
	}
	return evm.SignPersonal(s.key, msg), nil
}

// Close does nothing.
func (s *Signer) Close() error { return nil }

// Tamper applies the WSSH_DEVSIGNER_* message overrides.
func Tamper(m *proto.Message) {
	if v := os.Getenv("WSSH_DEVSIGNER_TS_OFFSET"); v != "" {
		if d, err := strconv.ParseInt(v, 10, 64); err == nil {
			m.TS += d
		}
	}
	if v := os.Getenv("WSSH_DEVSIGNER_HOST"); v != "" {
		m.Host = v
	}
	if v := os.Getenv("WSSH_DEVSIGNER_SERVER"); v != "" {
		m.Server = v
	}
	if v := os.Getenv("WSSH_DEVSIGNER_USER"); v != "" {
		m.User = v
	}
}

// OverrideToken applies WSSH_DEVSIGNER_TOKEN, _REPLAY and _RECORD.
func OverrideToken(tok string) string {
	if v := os.Getenv("WSSH_DEVSIGNER_TOKEN"); v != "" {
		tok = v
	}
	if f := os.Getenv("WSSH_DEVSIGNER_REPLAY"); f != "" {
		if b, err := os.ReadFile(f); err == nil {
			tok = strings.TrimSpace(string(b))
		}
	}
	if f := os.Getenv("WSSH_DEVSIGNER_RECORD"); f != "" {
		_ = os.WriteFile(f, []byte(tok+"\n"), 0o600)
	}
	return tok
}

// Delay sleeps for WSSH_DEVSIGNER_DELAY (a Go duration) before signing, to
// let a server-flow challenge expire.
func Delay() {
	if d, err := time.ParseDuration(os.Getenv("WSSH_DEVSIGNER_DELAY")); err == nil {
		time.Sleep(d)
	}
}

// SignStdin signs the message on stdin as the wallet would and prints a
// server-flow response line. Used by `wssh devsigner-sign` in the
// integration tests to answer hand-made challenges.
func SignStdin(stdin io.Reader, stdout io.Writer) int {
	s, err := New()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	msg, err := io.ReadAll(io.LimitReader(stdin, 4096))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	addr := evm.Address(s.key)
	fmt.Fprintln(stdout, proto.Response{Namespace: account.NamespaceEIP155, Account: addr, Signature: evm.SignPersonal(s.key, msg)}.String())
	return 0
}
