//go:build !devsigner

package devsigner

import (
	"context"
	"errors"
	"io"

	"github.com/lomaster1/wssh/shared/account"
	"github.com/lomaster1/wssh/shared/proto"
)

// Enabled reports whether this binary was built with the devsigner tag.
const Enabled = false

var errDisabled = errors.New("devsigner: not built in")

// Signer is unavailable in release builds.
type Signer struct{}

// New always fails in release builds.
func New() (*Signer, error) { return nil, errDisabled }

// Accounts is unavailable in release builds.
func (*Signer) Accounts(context.Context) ([]account.ID, error) { return nil, errDisabled }

// Sign is unavailable in release builds.
func (*Signer) Sign(context.Context, account.ID, []byte) (string, error) { return "", errDisabled }

// Close does nothing.
func (*Signer) Close() error { return nil }

// Tamper does nothing in release builds.
func Tamper(*proto.Message) {}

// OverrideToken returns tok unchanged in release builds.
func OverrideToken(tok string) string { return tok }

// Delay does nothing in release builds.
func Delay() {}

// SignStdin is unavailable in release builds.
func SignStdin(io.Reader, io.Writer) int { return 1 }
