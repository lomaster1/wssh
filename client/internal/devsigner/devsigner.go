//go:build devsigner

package devsigner

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	"github.com/lomaster1/wssh/shared/account"
	"github.com/lomaster1/wssh/shared/chains/evm"
	"github.com/lomaster1/wssh/shared/chains/solana"
	"github.com/lomaster1/wssh/shared/proto"
)

// Enabled reports whether this binary was built with the devsigner tag.
const Enabled = true

// defaultKey is Hardhat account #0, public knowledge, test use only.
const defaultKey = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"

// defaultSolanaSeed is the ed25519 seed of the default Solana test key
// (32 bytes of 0x01), public knowledge, test use only.
var defaultSolanaSeed = bytes.Repeat([]byte{1}, 32)

// Signer signs with a local test key: an EVM key, or with
// WSSH_DEVSIGNER_CHAIN=solana an ed25519 key that signs in the envelope
// WSSH_DEVSIGNER_SOLANA_FORMAT (raw, offchain-v0, offchain-v0-ledger,
// offchain-v1; default raw) like a wallet that wraps messages.
type Signer struct {
	key    *secp256k1.PrivateKey
	sol    ed25519.PrivateKey
	format solana.Format
}

// New returns a signer for WSSH_DEVSIGNER_KEY (32 bytes of hex: a secp256k1
// key, or an ed25519 seed for Solana) or the default test key.
func New() (*Signer, error) {
	h := os.Getenv("WSSH_DEVSIGNER_KEY")
	var b []byte
	if h != "" {
		var err error
		b, err = hex.DecodeString(strings.TrimPrefix(h, "0x"))
		if err != nil || len(b) != 32 {
			return nil, fmt.Errorf("devsigner: WSSH_DEVSIGNER_KEY must be 32 bytes of hex")
		}
	}
	switch chain := os.Getenv("WSSH_DEVSIGNER_CHAIN"); chain {
	case "", account.NamespaceEIP155:
		if b == nil {
			b, _ = hex.DecodeString(defaultKey)
		}
		return &Signer{key: secp256k1.PrivKeyFromBytes(b)}, nil
	case account.NamespaceSolana:
		if b == nil {
			b = defaultSolanaSeed
		}
		f := solana.Format(os.Getenv("WSSH_DEVSIGNER_SOLANA_FORMAT"))
		if f == "" {
			f = solana.FormatRaw
		}
		if !slices.Contains(solana.Formats, f) {
			return nil, fmt.Errorf("devsigner: unknown WSSH_DEVSIGNER_SOLANA_FORMAT %q", f)
		}
		return &Signer{sol: ed25519.NewKeyFromSeed(b), format: f}, nil
	default:
		return nil, fmt.Errorf("devsigner: unknown WSSH_DEVSIGNER_CHAIN %q", chain)
	}
}

func (s *Signer) id() account.ID {
	if s.sol != nil {
		return account.ID{Namespace: account.NamespaceSolana, Account: solana.Address(s.sol)}
	}
	return account.ID{Namespace: account.NamespaceEIP155, Account: evm.Address(s.key)}
}

// Accounts returns the single test account.
func (s *Signer) Accounts(context.Context) ([]account.ID, error) {
	return []account.ID{s.id()}, nil
}

// Sign signs msg as the wallet would.
func (s *Signer) Sign(_ context.Context, id account.ID, msg []byte) (string, error) {
	if id != s.id() {
		return "", fmt.Errorf("devsigner: unknown account %s", id)
	}
	if s.sol != nil {
		return solana.Sign(s.sol, msg, s.format)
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
	id := s.id()
	sig, err := s.Sign(context.Background(), id, msg)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Fprintln(stdout, proto.Response{Namespace: id.Namespace, Account: id.Account, Signature: sig}.String())
	return 0
}
