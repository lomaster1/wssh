package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"slices"

	"github.com/lomaster1/wssh/client/internal/bridge"
	"github.com/lomaster1/wssh/client/internal/installcmd"
	"github.com/lomaster1/wssh/shared/account"
	"github.com/lomaster1/wssh/shared/chains/near"
	"github.com/lomaster1/wssh/shared/proto"
)

// browserChains are the namespaces the browser page can sign for.
var browserChains = []string{account.NamespaceNEAR, account.NamespaceSolana}

// identifyRecipient is the NEP-413 recipient of the identify message. It is
// not of the form wssh:<server>, and the message is not a login message, so
// the signature is useless for logging in.
const identifyRecipient = "wssh-identify"

// identifyMessage is what a NEAR wallet signs so that wssh learns the
// account and the key it signs with (an account has many keys; the
// allowlist names one).
func identifyMessage(nonce string) string {
	return "wssh identify v1\nThis signature only shows wssh your account and key. It logs in nowhere.\nnonce: " + nonce
}

// browserWallet signs through a page served on 127.0.0.1 (package bridge).
// It keeps no session: each signature opens a browser tab, and the account
// is chosen in the wallet. With a fixed bridge_port the page keeps one
// origin, so wallets can remember it as a connected site.
type browserWallet struct {
	status io.Writer
	open   func(url string) error
	port   int // bridge_port; 0 = random
}

// Accounts is empty: the account is chosen in the wallet.
func (*browserWallet) Accounts(context.Context) ([]account.ID, error) { return nil, nil }

// Close does nothing.
func (*browserWallet) Close() error { return nil }

func chainsFor(hint account.ID) []string {
	if hint.Namespace != "" {
		return []string{hint.Namespace}
	}
	return browserChains
}

// resultAccount validates the account the page returned.
func resultAccount(r bridge.Result, chains []string, hint account.ID) (account.ID, error) {
	if !slices.Contains(chains, r.Namespace) {
		return account.ID{}, fmt.Errorf("the browser page returned an account of namespace %q", bridge.Sanitize(r.Namespace))
	}
	id, err := account.Normalize(r.Namespace, r.Account)
	if err != nil {
		return account.ID{}, fmt.Errorf("the wallet returned an invalid account %q: %w", bridge.Sanitize(r.Account), err)
	}
	if hint.Namespace != "" && id != hint {
		return account.ID{}, fmt.Errorf("the wallet used %s, not %s; choose that account in the wallet", id, hint)
	}
	return id, nil
}

// Sign has a browser wallet sign msg, a canonical login message. For NEAR
// the NEP-413 nonce and recipient come from the message itself.
func (b *browserWallet) Sign(ctx context.Context, id account.ID, msg []byte) (signed, error) {
	m, err := proto.ParseMessage(msg)
	if err != nil {
		return signed{}, err
	}
	req := bridge.Request{
		Mode:      bridge.ModeSign,
		Chains:    chainsFor(id),
		Message:   string(msg),
		Nonce:     m.Nonce,
		Recipient: near.Recipient(m.Server),
		Title:     fmt.Sprintf("Log in to %s as %s", m.Server, m.User),
	}
	if id.Namespace != "" {
		req.Account = id.String()
	}
	r, err := bridge.Run(ctx, req, bridge.Options{Open: b.open, Status: b.status, Port: b.port})
	if err != nil {
		return signed{}, err
	}
	got, err := resultAccount(r, req.Chains, id)
	if err != nil {
		return signed{}, err
	}
	return signed{ID: got, Sig: r.Signature, Key: r.PublicKey}, nil
}

// Identify asks the browser for an account to put into the server's
// allowlist. A NEAR wallet signs an identify message to reveal the key it
// signs with; the signature is checked here.
func (b *browserWallet) Identify(ctx context.Context, hint account.ID) (installcmd.Address, error) {
	nonce, err := randomNonce()
	if err != nil {
		return installcmd.Address{}, err
	}
	req := bridge.Request{
		Mode:      bridge.ModeIdentify,
		Chains:    chainsFor(hint),
		Message:   identifyMessage(nonce),
		Nonce:     nonce,
		Recipient: identifyRecipient,
		Title:     "Show wssh the wallet account to allow on the server",
	}
	if hint.Namespace != "" {
		req.Account = hint.String()
	}
	r, err := bridge.Run(ctx, req, bridge.Options{Open: b.open, Status: b.status, Port: b.port})
	if err != nil {
		return installcmd.Address{}, err
	}
	id, err := resultAccount(r, req.Chains, hint)
	if err != nil {
		return installcmd.Address{}, err
	}
	addr := installcmd.Address{ID: id}
	if !account.NeedsKey(id.Namespace) {
		return addr, nil
	}
	sig, err := normalizeNEAR(r.Signature)
	if err != nil {
		return addr, err
	}
	key, err := normalizeNEARKey(r.PublicKey)
	if err != nil {
		return addr, err
	}
	var n [32]byte
	hex.Decode(n[:], []byte(nonce))
	if err := near.Verify([]byte(req.Message), n, req.Recipient, sig, key); err != nil {
		return addr, fmt.Errorf("the wallet's signature does not verify for key ed25519:%s: %w", key, err)
	}
	addr.Key = key
	return addr, nil
}
