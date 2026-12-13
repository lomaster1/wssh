package proto

import (
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/lomaster1/wssh/shared/account"
	"github.com/lomaster1/wssh/shared/chains/near"
	"github.com/lomaster1/wssh/shared/chains/solana"
)

// Limits of the PAM conversation (SPEC 3.2, 3.3).
const (
	MaxTokenLen    = 512
	MaxResponseLen = 512
	MaxPromptLen   = 512

	// ChallengeMarker starts the challenge in the PAM prompt.
	ChallengeMarker = "wssh-challenge:v1:"
	// PromptSuffix follows the encoded challenge in the PAM prompt.
	PromptSuffix = " signature: "
)

// ErrUnsupportedNamespace is returned (wrapped) for a token or response whose
// namespace is well formed but not supported by this version.
var ErrUnsupportedNamespace = account.ErrUnsupportedNamespace

var (
	evmSigRe = regexp.MustCompile(`^0x[0-9a-f]{130}$`)
	tsRe     = regexp.MustCompile(`^(0|[1-9][0-9]{0,11})$`)
)

// checkCredential validates the namespace-specific fields shared by tokens
// and responses. base is the error to wrap.
func checkCredential(base error, ns, acct, sig, extra string, hasExtra bool) error {
	if !account.ValidNamespace(ns) {
		return fmt.Errorf("%w: bad namespace", base)
	}
	if !account.Supported(ns) {
		return fmt.Errorf("%w: %w %q", base, ErrUnsupportedNamespace, ns)
	}
	if !account.IsCanonical(ns, acct) {
		return fmt.Errorf("%w: account not canonical for %s", base, ns)
	}
	switch ns {
	case account.NamespaceEIP155:
		if !evmSigRe.MatchString(sig) {
			return fmt.Errorf("%w: signature must be 0x followed by 130 lowercase hex digits", base)
		}
	case account.NamespaceSolana, account.NamespaceNEAR:
		if _, err := solana.ParseSignature(sig); err != nil {
			return fmt.Errorf("%w: signature must be 64 bytes in base58", base)
		}
	}
	// extra carries the public key for NEAR (SPEC 10, stage 3), in base58
	// without the "ed25519:" prefix (':' separates the fields).
	if account.NeedsKey(ns) {
		if !hasExtra {
			return fmt.Errorf("%w: missing public key for %s", base, ns)
		}
		if k, err := near.ParsePublicKey(extra); err != nil || solana.EncodeBase58(k) != extra {
			return fmt.Errorf("%w: public key must be 32 bytes in base58, without a prefix", base)
		}
	} else if hasExtra {
		return fmt.Errorf("%w: unexpected extra field for %s", base, ns)
	}
	return nil
}

// hasSpaceOrControl reports whether s contains whitespace, control or
// non-ASCII bytes, none of which may appear in a token or response.
func hasSpaceOrControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c <= ' ' || c >= 0x7f {
			return true
		}
	}
	return false
}

// Token is the client-flow credential (SPEC 3.2):
//
//	v1:<namespace>:<account>:<server>:<ts>:<nonce>:<signature>[:<extra>]
type Token struct {
	Namespace string
	Account   string
	Server    string
	TS        int64
	Nonce     string
	Signature string
	Extra     string // NEAR: base58 public key; must be empty for eip155 and solana
}

// String formats the token. It does not validate; use ParseToken on the
// result to check it.
func (t Token) String() string {
	s := strings.Join([]string{"v1", t.Namespace, t.Account, t.Server, strconv.FormatInt(t.TS, 10), t.Nonce, t.Signature}, ":")
	if t.Extra != "" {
		s += ":" + t.Extra
	}
	return s
}

// Message rebuilds the client-flow message this token claims to sign, using
// the host fingerprint and user known to the verifier.
func (t Token) Message(host, user string) Message {
	return Message{Flow: FlowClient, Server: t.Server, Host: host, User: user, TS: t.TS, Nonce: t.Nonce}
}

// ParseToken parses a client-flow token strictly.
func ParseToken(s string) (Token, error) {
	if len(s) > MaxTokenLen {
		return Token{}, fmt.Errorf("%w: too long", ErrToken)
	}
	if hasSpaceOrControl(s) {
		return Token{}, fmt.Errorf("%w: whitespace or control characters", ErrToken)
	}
	f := strings.Split(s, ":")
	if len(f) != 7 && len(f) != 8 {
		return Token{}, fmt.Errorf("%w: wrong number of fields", ErrToken)
	}
	if f[0] != "v1" {
		return Token{}, fmt.Errorf("%w: unknown version", ErrToken)
	}
	t := Token{Namespace: f[1], Account: f[2], Server: f[3], Nonce: f[5], Signature: f[6]}
	hasExtra := len(f) == 8
	if hasExtra {
		if f[7] == "" {
			return Token{}, fmt.Errorf("%w: empty extra field", ErrToken)
		}
		t.Extra = f[7]
	}
	if err := checkCredential(ErrToken, t.Namespace, t.Account, t.Signature, t.Extra, hasExtra); err != nil {
		return Token{}, err
	}
	if !ValidServerName(t.Server) {
		return Token{}, fmt.Errorf("%w: bad server name", ErrToken)
	}
	if !tsRe.MatchString(f[4]) {
		return Token{}, fmt.Errorf("%w: bad ts", ErrToken)
	}
	ts, err := strconv.ParseInt(f[4], 10, 64)
	if err != nil || ts > MaxUnix {
		return Token{}, fmt.Errorf("%w: bad ts", ErrToken)
	}
	t.TS = ts
	if !ValidNonce(t.Nonce) {
		return Token{}, fmt.Errorf("%w: bad nonce", ErrToken)
	}
	return t, nil
}

// Response is the server-flow answer to a challenge (SPEC 3.3):
//
//	v1:<namespace>:<account>:<signature>[:<extra>]
type Response struct {
	Namespace string
	Account   string
	Signature string
	Extra     string
}

// String formats the response.
func (r Response) String() string {
	s := strings.Join([]string{"v1", r.Namespace, r.Account, r.Signature}, ":")
	if r.Extra != "" {
		s += ":" + r.Extra
	}
	return s
}

// ParseResponse parses a server-flow response strictly.
func ParseResponse(s string) (Response, error) {
	if len(s) > MaxResponseLen {
		return Response{}, fmt.Errorf("%w: too long", ErrResponse)
	}
	if hasSpaceOrControl(s) {
		return Response{}, fmt.Errorf("%w: whitespace or control characters", ErrResponse)
	}
	f := strings.Split(s, ":")
	if len(f) != 4 && len(f) != 5 {
		return Response{}, fmt.Errorf("%w: wrong number of fields", ErrResponse)
	}
	if f[0] != "v1" {
		return Response{}, fmt.Errorf("%w: unknown version", ErrResponse)
	}
	r := Response{Namespace: f[1], Account: f[2], Signature: f[3]}
	hasExtra := len(f) == 5
	if hasExtra {
		if f[4] == "" {
			return Response{}, fmt.Errorf("%w: empty extra field", ErrResponse)
		}
		r.Extra = f[4]
	}
	if err := checkCredential(ErrResponse, r.Namespace, r.Account, r.Signature, r.Extra, hasExtra); err != nil {
		return Response{}, err
	}
	return r, nil
}

var challengeEnc = base64.RawURLEncoding.Strict()

// EncodeChallenge returns the unpadded base64url form of a message, as used in
// the prompt and on the verifier's stdin.
func EncodeChallenge(msg []byte) string { return challengeEnc.EncodeToString(msg) }

// DecodeChallenge decodes the unpadded base64url form strictly. It does not
// parse the message.
func DecodeChallenge(s string) ([]byte, error) {
	if len(s) > challengeEnc.EncodedLen(MaxMessageLen) {
		return nil, fmt.Errorf("%w: too long", ErrChallenge)
	}
	b, err := challengeEnc.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("%w: bad base64url", ErrChallenge)
	}
	return b, nil
}

// ChallengePrompt returns the PAM prompt text for a message:
//
//	wssh-challenge:v1:<base64url(message)> signature:
func ChallengePrompt(msg []byte) (string, error) {
	if len(msg) > MaxMessageLen {
		return "", fmt.Errorf("%w: message too long", ErrChallenge)
	}
	p := ChallengeMarker + EncodeChallenge(msg) + PromptSuffix
	if len(p) > MaxPromptLen {
		return "", fmt.Errorf("%w: prompt too long", ErrChallenge)
	}
	return p, nil
}

// ErrNoChallenge means the prompt does not contain a wssh challenge at all.
var ErrNoChallenge = errors.New("proto: prompt has no wssh challenge")

// ExtractChallenge finds the challenge in a prompt shown by ssh and returns
// the decoded message bytes. ssh may prepend text such as "(user@host) ", so
// the marker may appear anywhere, but exactly once, and must be followed by
// the encoded message and the suffix (trailing whitespace may be trimmed).
func ExtractChallenge(prompt string) ([]byte, error) {
	i := strings.Index(prompt, ChallengeMarker)
	if i < 0 {
		return nil, ErrNoChallenge
	}
	if strings.Count(prompt, ChallengeMarker) != 1 {
		return nil, fmt.Errorf("%w: more than one challenge", ErrChallenge)
	}
	rest := prompt[i+len(ChallengeMarker):]
	enc, tail, ok := strings.Cut(rest, " ")
	if !ok || strings.TrimRight(" "+tail, " \t\r\n") != strings.TrimRight(PromptSuffix, " ") {
		return nil, fmt.Errorf("%w: bad suffix", ErrChallenge)
	}
	return DecodeChallenge(enc)
}
