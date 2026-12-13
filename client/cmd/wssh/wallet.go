package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/lomaster1/wssh/client/internal/bridge"
	"github.com/lomaster1/wssh/client/internal/config"
	"github.com/lomaster1/wssh/client/internal/devsigner"
	"github.com/lomaster1/wssh/client/internal/installcmd"
	"github.com/lomaster1/wssh/shared/account"
	"github.com/lomaster1/wssh/shared/chains/evm"
	"github.com/lomaster1/wssh/shared/chains/near"
	"github.com/lomaster1/wssh/shared/chains/solana"
)

// signed is a wallet's answer to a signing request, as the wallet sent it.
type signed struct {
	ID  account.ID // the account that signed
	Sig string     // personal_sign 0x-hex, solana_signMessage's string, NEAR base64
	Key string     // NEAR: the public key that signed ("ed25519:<base58>")
}

// wallet signs login messages: a WalletConnect session, the browser
// bridge, or the devsigner in test builds.
type wallet interface {
	Accounts(ctx context.Context) ([]account.ID, error)
	// Sign has the wallet sign msg with id. Wallets that choose the account
	// themselves (accountChooser) accept the zero ID.
	Sign(ctx context.Context, id account.ID, msg []byte) (signed, error)
	Close() error
}

// accountChooser is a wallet without a stored session: the account is
// chosen in the wallet when it signs (the browser bridge).
type accountChooser interface {
	// Identify asks the wallet for an account, and for NEAR its key.
	Identify(ctx context.Context, hint account.ID) (installcmd.Address, error)
}

// keyHolder is a wallet that knows the key of its NEAR accounts without
// signing (the devsigner).
type keyHolder interface {
	KeyOf(id account.ID) string
}

// errNoSession means there is no WalletConnect session on disk.
var errNoSession = errors.New("no wallet is paired; run: wssh pair")

// walletKind decides how to reach the wallet: --wallet, then "wallet" in
// the config, then the browser for NEAR accounts (no WalletConnect wallet
// signs NEP-413 for wssh) and WalletConnect for everything else.
func walletKind(g globalFlags, cfg *config.Config) string {
	switch {
	case g.wallet != "":
		return g.wallet
	case cfg.Wallet != "":
		return cfg.Wallet
	}
	s := g.account
	if s == "" {
		s = cfg.DefaultAccount
	}
	if id, err := account.Parse(s); err == nil && id.Namespace == account.NamespaceNEAR {
		return config.Browser
	}
	return config.WalletConnect
}

// openWallet returns the signer. With pair set, a missing WalletConnect
// session starts pairing (QR code on stderr) instead of failing.
var openWallet = func(ctx context.Context, cfg *config.Config, kind string, pair bool, status io.Writer) (wallet, error) {
	if devsigner.Enabled {
		s, err := devsigner.New()
		if err != nil {
			return nil, err
		}
		return devWallet{s}, nil
	}
	if kind == config.Browser {
		return &browserWallet{status: status, open: bridge.OpenBrowser, port: cfg.BridgePort}, nil
	}
	return openWalletConnect(ctx, cfg, pair, status)
}

// devWallet adapts the devsigner to the wallet interface.
type devWallet struct{ *devsigner.Signer }

func (d devWallet) Sign(ctx context.Context, id account.ID, msg []byte) (signed, error) {
	s, err := d.Signer.Sign(ctx, id, msg)
	return signed{ID: s.ID, Sig: s.Sig, Key: s.Key}, err
}

// loginAccount picks the account to sign with. A wallet that chooses
// accounts itself gets the --account or default_account hint, or the zero
// ID to let the user choose.
func loginAccount(ctx context.Context, w wallet, flag, def string) (account.ID, error) {
	if _, ok := w.(accountChooser); ok {
		return browserAccount(flag, def)
	}
	accounts, err := w.Accounts(ctx)
	if err != nil {
		return account.ID{}, err
	}
	return chooseAccount(accounts, flag, def)
}

// browserAccount validates an account hint for the browser bridge.
func browserAccount(flag, def string) (account.ID, error) {
	s, from := flag, "--account"
	if s == "" {
		s, from = def, "default_account"
	}
	if s == "" {
		return account.ID{}, nil
	}
	id, err := account.Parse(s)
	if err != nil {
		return account.ID{}, fmt.Errorf("%s %q: %w", from, s, err)
	}
	if !slices.Contains(browserChains, id.Namespace) {
		return account.ID{}, fmt.Errorf("%s %s cannot sign in the browser, which handles NEAR and Solana; use --wallet walletconnect", from, id)
	}
	return id, nil
}

// chooseAccount picks the signing account: --account, then default_account
// from the config, then the only account of the session.
func chooseAccount(accounts []account.ID, flag, def string) (account.ID, error) {
	if len(accounts) == 0 {
		return account.ID{}, errors.New("the wallet session has no accounts; run: wssh unpair && wssh pair")
	}
	pick := func(s, from string) (account.ID, error) {
		id, err := account.Parse(s)
		if err != nil {
			return account.ID{}, fmt.Errorf("%s %q: %w", from, s, err)
		}
		if !slices.Contains(accounts, id) {
			return account.ID{}, fmt.Errorf("%s %s is not in the wallet session; connected: %s", from, id, listIDs(accounts))
		}
		return id, nil
	}
	if flag != "" {
		return pick(flag, "--account")
	}
	if def != "" {
		return pick(def, "default_account")
	}
	if len(accounts) == 1 {
		return accounts[0], nil
	}
	return account.ID{}, fmt.Errorf("the wallet has several accounts (%s); choose one with --account or default_account in the config", listIDs(accounts))
}

func listIDs(ids []account.ID) string {
	s := make([]string, len(ids))
	for i, id := range ids {
		s[i] = id.String()
	}
	return strings.Join(s, ", ")
}

// normalizeSignature turns a wallet's signature into the token form.
func normalizeSignature(ns, sig string) (string, error) {
	switch ns {
	case account.NamespaceEIP155:
		return normalizeEVM(sig)
	case account.NamespaceSolana:
		return normalizeSolana(sig)
	case account.NamespaceNEAR:
		return normalizeNEAR(sig)
	}
	return "", fmt.Errorf("unsupported namespace %q", ns)
}

// normalizeSolana accepts the signature as base58 (the documented form) or,
// leniently, as hex or base64 of 64 bytes, and returns base58. The result
// is verified locally afterwards, so leniency here cannot admit a bad one.
func normalizeSolana(sig string) (string, error) {
	s := strings.TrimSpace(sig)
	if b, err := solana.ParseSignature(s); err == nil {
		return solana.EncodeBase58(b), nil
	}
	if b, err := hex.DecodeString(strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")); err == nil && len(b) == 64 {
		return solana.EncodeBase58(b), nil
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == 64 {
		return solana.EncodeBase58(b), nil
	}
	return "", fmt.Errorf("the wallet returned a malformed signature")
}

// normalizeNEAR accepts the signature as base64 (what NEAR wallets return)
// or base58 and returns base58, the token form.
func normalizeNEAR(sig string) (string, error) {
	s := strings.TrimSpace(sig)
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == 64 {
		return solana.EncodeBase58(b), nil
	}
	if b, err := near.ParseSignature(s); err == nil {
		return solana.EncodeBase58(b), nil
	}
	return "", fmt.Errorf("the wallet returned a malformed signature")
}

// normalizeNEARKey turns "ed25519:<base58>" into the bare base58 key of the
// token's extra field.
func normalizeNEARKey(key string) (string, error) {
	k, err := near.ParsePublicKey(strings.TrimSpace(key))
	if err != nil {
		return "", fmt.Errorf("the wallet returned no valid ed25519 public key")
	}
	return solana.EncodeBase58(k), nil
}

// normalizeEVM turns a personal_sign result into 0x + 130 lowercase hex
// digits with v in {27, 28}.
func normalizeEVM(sig string) (string, error) {
	s := strings.TrimSpace(sig)
	if strings.HasPrefix(s, "0X") {
		s = "0x" + s[2:]
	}
	raw, err := evm.ParseSignature(s)
	if err != nil {
		return "", fmt.Errorf("the wallet returned a malformed signature")
	}
	if raw[64] < 27 {
		raw[64] += 27
	}
	return fmt.Sprintf("0x%x", raw), nil
}
