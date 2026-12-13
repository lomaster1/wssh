// Package pamio reads the credential from stdin as passed by pam_exec or
// pam_wssh.so, and the PAM_* environment (SPEC 4.2).
package pamio

import (
	"errors"
	"io"
	"os"
	"strings"
	"unicode"

	"github.com/lomaster1/wssh/shared/proto"
)

// MaxInput bounds how much of stdin is read. It covers the longest input,
// two lines in the server flow (encoded challenge and response).
const MaxInput = 2048

// ErrTooLong means stdin held more than MaxInput bytes.
var ErrTooLong = errors.New("pamio: input too long")

// ReadInput reads stdin up to MaxInput bytes and cuts trailing NUL, LF and
// CR bytes (pam_exec appends a NUL to the authentication token).
func ReadInput(r io.Reader) (string, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxInput+1))
	if err != nil {
		return "", err
	}
	if len(data) > MaxInput {
		return "", ErrTooLong
	}
	return strings.TrimRight(string(data), "\x00\n\r"), nil
}

// Env is the PAM environment passed to the verifier.
type Env struct {
	User  string // normalized PAM_USER for the message user line
	RHost string // PAM_RHOST, for logs only
}

// ErrUser means PAM_USER is missing or not an accepted login name.
var ErrUser = errors.New("pamio: PAM_USER missing or invalid")

// ReadEnv reads PAM_USER and PAM_RHOST from getenv (os.Getenv in production).
func ReadEnv(getenv func(string) string) (Env, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	e := Env{RHost: SanitizeForLog(getenv("PAM_RHOST"), 255)}
	u, ok := proto.NormalizeUser(getenv("PAM_USER"))
	if !ok {
		return e, ErrUser
	}
	e.User = u
	return e, nil
}

// SanitizeForLog keeps printable ASCII and replaces anything else with '?',
// truncating to max bytes, so values from the environment cannot forge log
// lines.
func SanitizeForLog(s string, max int) string {
	if len(s) > max {
		s = s[:max]
	}
	return strings.Map(func(r rune) rune {
		if r > unicode.MaxASCII || !unicode.IsPrint(r) || r == ' ' {
			return '?'
		}
		return r
	}, s)
}
