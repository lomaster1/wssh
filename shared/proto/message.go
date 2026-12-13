// Package proto implements the wssh v1 wire formats: the canonical message
// that wallets sign, the client-flow token, the server-flow challenge prompt
// and response, and the UTC time format.
//
// Every parser is strict: a value is accepted only if formatting it again
// yields exactly the same bytes.
package proto

import (
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Fixed lines and limits of the v1 message (SPEC 3.1).
const (
	Header        = "wssh login v1"
	Warning       = "Sign only if you just ran wssh yourself"
	MaxMessageLen = 360

	// TimeLayout is the only accepted form of the ts line (SPEC 3.1.1).
	TimeLayout = "2006-01-02T15:04:05Z"

	// MaxUnix is 9999-12-31T23:59:59Z, the last second TimeLayout can express.
	MaxUnix = 253402300799
)

// Flow names who composed the message.
type Flow string

// Flows.
const (
	FlowClient Flow = "client"
	FlowServer Flow = "server"
)

// Errors returned by the parsers. Callers may wrap them with context.
var (
	ErrMessage   = errors.New("proto: malformed message")
	ErrTime      = errors.New("proto: malformed time")
	ErrToken     = errors.New("proto: malformed token")
	ErrResponse  = errors.New("proto: malformed response")
	ErrChallenge = errors.New("proto: malformed challenge prompt")
)

var (
	serverRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	userRe   = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)
	nonceRe  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	hostRe   = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)
)

// ValidServerName reports whether s may appear in the server line.
func ValidServerName(s string) bool { return serverRe.MatchString(s) }

// ValidUser reports whether s is an accepted POSIX login name. Comparison of
// user names is case-insensitive, but the message carries the name as given.
func ValidUser(s string) bool { return userRe.MatchString(s) }

// NormalizeUser lowercases a login name for the user line and reports whether
// the result is valid. Both sides normalize, so the comparison of user names
// is case-insensitive (SPEC 3.1).
func NormalizeUser(s string) (string, bool) {
	u := strings.ToLower(s)
	return u, ValidUser(u)
}

// ValidNonce reports whether s is 64 lowercase hex characters.
func ValidNonce(s string) bool { return nonceRe.MatchString(s) }

// ValidHostFingerprint reports whether s is "SHA256:" followed by the
// unpadded standard base64 of 32 bytes, as printed by ssh-keygen -lf.
func ValidHostFingerprint(s string) bool {
	if !hostRe.MatchString(s) {
		return false
	}
	raw, err := base64.RawStdEncoding.Strict().DecodeString(s[len("SHA256:"):])
	return err == nil && len(raw) == 32
}

// FormatTime formats Unix seconds as UTC in TimeLayout. The local time zone
// is never consulted.
func FormatTime(unix int64) string {
	return time.Unix(unix, 0).UTC().Format(TimeLayout)
}

// ParseTime parses a TimeLayout string strictly and returns Unix seconds.
// Fractions, offsets, a lowercase z or a space instead of T are rejected.
func ParseTime(s string) (int64, error) {
	if len(s) != len(TimeLayout) {
		return 0, ErrTime
	}
	t, err := time.Parse(TimeLayout, s)
	if err != nil {
		return 0, ErrTime
	}
	unix := t.Unix()
	if unix < 0 || unix > MaxUnix || FormatTime(unix) != s {
		return 0, ErrTime
	}
	return unix, nil
}

// Message is the content of a v1 canonical message.
type Message struct {
	Flow   Flow
	Server string
	Host   string // SHA256:… fingerprint of the server's ed25519 host key
	User   string
	TS     int64 // Unix seconds, UTC
	Nonce  string
}

// Validate checks every field against SPEC 3.1.
func (m Message) Validate() error {
	switch {
	case m.Flow != FlowClient && m.Flow != FlowServer:
		return fmt.Errorf("%w: bad flow", ErrMessage)
	case !ValidServerName(m.Server):
		return fmt.Errorf("%w: bad server name", ErrMessage)
	case !ValidHostFingerprint(m.Host):
		return fmt.Errorf("%w: bad host fingerprint", ErrMessage)
	case !ValidUser(m.User):
		return fmt.Errorf("%w: bad user", ErrMessage)
	case m.TS < 0 || m.TS > MaxUnix:
		return fmt.Errorf("%w: ts out of range", ErrMessage)
	case !ValidNonce(m.Nonce):
		return fmt.Errorf("%w: bad nonce", ErrMessage)
	}
	return nil
}

// Marshal validates m and returns the exact bytes to sign.
func (m Message) Marshal() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	s := strings.Join([]string{
		Header,
		Warning,
		"flow: " + string(m.Flow),
		"server: " + m.Server,
		"host: " + m.Host,
		"user: " + m.User,
		"ts: " + FormatTime(m.TS),
		"nonce: " + m.Nonce,
	}, "\n")
	if len(s) > MaxMessageLen {
		// Unreachable with the field limits above; kept as a guard.
		return nil, fmt.Errorf("%w: too long", ErrMessage)
	}
	return []byte(s), nil
}

// ParseMessage parses a canonical message strictly.
func ParseMessage(b []byte) (Message, error) {
	if len(b) > MaxMessageLen {
		return Message{}, fmt.Errorf("%w: too long", ErrMessage)
	}
	lines := strings.Split(string(b), "\n")
	if len(lines) != 8 || lines[0] != Header || lines[1] != Warning {
		return Message{}, fmt.Errorf("%w: bad structure", ErrMessage)
	}
	var vals [6]string
	for i, key := range []string{"flow: ", "server: ", "host: ", "user: ", "ts: ", "nonce: "} {
		v, ok := strings.CutPrefix(lines[i+2], key)
		if !ok {
			return Message{}, fmt.Errorf("%w: expected %q line", ErrMessage, strings.TrimSuffix(key, " "))
		}
		vals[i] = v
	}
	ts, err := ParseTime(vals[4])
	if err != nil {
		return Message{}, fmt.Errorf("%w: bad ts", ErrMessage)
	}
	m := Message{Flow: Flow(vals[0]), Server: vals[1], Host: vals[2], User: vals[3], TS: ts, Nonce: vals[5]}
	again, err := m.Marshal()
	if err != nil {
		return Message{}, err
	}
	if string(again) != string(b) {
		return Message{}, fmt.Errorf("%w: not canonical", ErrMessage)
	}
	return m, nil
}
