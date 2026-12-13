// Package challenge checks a server-flow challenge on the client before it is
// signed: structure, host fingerprint, user, time and nonce (SPEC 6.5).
package challenge

import (
	"errors"
	"fmt"
	"strings"

	"github.com/lomaster1/wssh/shared/proto"
)

// MaxClockDiff is the sanity bound on the challenge time, seconds.
const MaxClockDiff = 600

// Expect is what this connection was made for.
type Expect struct {
	Host   string // fingerprint from known_hosts (or --hostkey-fingerprint)
	User   string // normalized ssh -G user
	Server string // ssh -G hostname
	Now    int64  // local UTC Unix seconds
}

// ErrWrongHost means the challenge names another host key: the server we
// talk to may be relaying another server's challenge.
var ErrWrongHost = errors.New("challenge is for another server")

// Check returns the parsed challenge if it may be signed, plus warnings for
// the user. msg must be signed as it is, byte for byte.
func Check(msg []byte, e Expect) (proto.Message, []string, error) {
	// 1. Canonical v1, flow server, at most 360 bytes; ParseMessage also
	// checks the nonce format (5).
	m, err := proto.ParseMessage(msg)
	if err != nil {
		return m, nil, fmt.Errorf("the server sent a malformed challenge: %w", err)
	}
	if m.Flow != proto.FlowServer {
		return m, nil, errors.New("the server sent a challenge that is not for the server flow")
	}
	// 2. Host key of this connection.
	if m.Host != e.Host {
		return m, nil, fmt.Errorf("%w: it names host key %s, but known_hosts has %s for this connection. "+
			"The server you are connected to may be forwarding another server's login (possible server impersonation); nothing was signed",
			ErrWrongHost, m.Host, e.Host)
	}
	// 3. User.
	if m.User != e.User {
		return m, nil, fmt.Errorf("the challenge is for user %q, but you log in as %q; nothing was signed", m.User, e.User)
	}
	// 4. Time, loosely.
	if d := e.Now - m.TS; d > MaxClockDiff || d < -MaxClockDiff {
		return m, nil, fmt.Errorf("the challenge time %s is %ds away from this computer's clock; check the clock (NTP) here and on the server", proto.FormatTime(m.TS), d)
	}
	if !proto.ValidNonce(m.Nonce) {
		return m, nil, errors.New("the challenge has a malformed nonce")
	}
	var warn []string
	if !strings.EqualFold(m.Server, e.Server) {
		warn = append(warn, fmt.Sprintf("the server calls itself %q, you connected to %q (fine for an IP address or an alias)", m.Server, e.Server))
	}
	return m, warn, nil
}
