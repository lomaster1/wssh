// Package account parses, normalizes and compares account identifiers of the
// form <namespace>:<account> (CAIP-10 without the chain reference).
//
// The same functions are used for the server allowlist, for tokens and
// responses, and for the client's install command, so an address accepted in
// one place is accepted everywhere.
package account

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/lomaster1/wssh/shared/chains/near"
	"github.com/lomaster1/wssh/shared/chains/solana"
)

// CAIP-2 namespaces.
const (
	NamespaceEIP155 = "eip155" // EVM chains
	NamespaceSolana = "solana"
	NamespaceNEAR   = "near"
)

var (
	// ErrSyntax means the string is not <namespace>:<account> at all.
	ErrSyntax = errors.New("account: malformed identifier")
	// ErrUnsupportedNamespace means the namespace is well formed but this
	// version does not know how to verify it.
	ErrUnsupportedNamespace = errors.New("account: unsupported namespace")
	// ErrInvalidAccount means the namespace is known but the account is not
	// valid for it.
	ErrInvalidAccount = errors.New("account: invalid account for namespace")
)

var (
	// CAIP-2 namespace syntax.
	namespaceRe = regexp.MustCompile(`^[-a-z0-9]{3,8}$`)
	// CAIP-10 account_address syntax.
	addressRe = regexp.MustCompile(`^[-.%a-zA-Z0-9]{1,128}$`)
	// EVM address, any case.
	evmAddressRe = regexp.MustCompile(`^0x[0-9a-fA-F]{40}$`)
)

// ID is a normalized account identifier.
type ID struct {
	Namespace string
	Account   string
}

// String returns "<namespace>:<account>".
func (id ID) String() string { return id.Namespace + ":" + id.Account }

// Supported reports whether signatures of the namespace can be verified.
func Supported(namespace string) bool {
	return namespace == NamespaceEIP155 || namespace == NamespaceSolana || namespace == NamespaceNEAR
}

// NeedsKey reports whether accounts of the namespace are bound to a public
// key that travels with the signature (NEAR: an account has many keys).
func NeedsKey(namespace string) bool { return namespace == NamespaceNEAR }

// ValidNamespace reports whether s is a syntactically valid CAIP-2 namespace.
func ValidNamespace(s string) bool { return namespaceRe.MatchString(s) }

// Normalize validates an account for a namespace and returns its canonical
// form. EVM addresses are lowercased; Solana accounts are base58 ed25519
// public keys, case-sensitive, and must not be small-order points; NEAR
// accounts are account IDs (alice.near, or 64 hex digits).
//
// A syntactically valid but unknown namespace returns ErrUnsupportedNamespace,
// so callers can skip such entries for forward compatibility.
func Normalize(namespace, acct string) (ID, error) {
	if namespace == NamespaceNEAR {
		// NEAR account IDs may contain '_', which CAIP-10's generic
		// account_address syntax does not allow.
		if !near.ValidAccountID(acct) {
			return ID{}, fmt.Errorf("%w: want a NEAR account ID such as alice.near (lowercase)", ErrInvalidAccount)
		}
		return ID{Namespace: namespace, Account: acct}, nil
	}
	if !namespaceRe.MatchString(namespace) || !addressRe.MatchString(acct) {
		return ID{}, ErrSyntax
	}
	switch namespace {
	case NamespaceEIP155:
		if !evmAddressRe.MatchString(acct) {
			return ID{}, fmt.Errorf("%w: want 0x followed by 40 hex digits", ErrInvalidAccount)
		}
		return ID{Namespace: namespace, Account: strings.ToLower(acct)}, nil
	case NamespaceSolana:
		if _, err := solana.ParsePublicKey(acct); err != nil {
			return ID{}, fmt.Errorf("%w: want a base58 ed25519 public key (32 bytes)", ErrInvalidAccount)
		}
		return ID{Namespace: namespace, Account: acct}, nil
	default:
		return ID{}, ErrUnsupportedNamespace
	}
}

// Parse parses and normalizes "<namespace>:<account>".
func Parse(s string) (ID, error) {
	ns, acct, ok := strings.Cut(s, ":")
	if !ok {
		return ID{}, ErrSyntax
	}
	return Normalize(ns, acct)
}

// IsCanonical reports whether acct is already in the canonical form for the
// namespace, as tokens and responses require.
func IsCanonical(namespace, acct string) bool {
	id, err := Normalize(namespace, acct)
	return err == nil && id.Account == acct
}
