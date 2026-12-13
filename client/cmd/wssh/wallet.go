package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/lomaster1/wssh/client/internal/config"
	"github.com/lomaster1/wssh/client/internal/devsigner"
	"github.com/lomaster1/wssh/shared/account"
	"github.com/lomaster1/wssh/shared/chains/evm"
)

// wallet signs login messages: a WalletConnect session, or the devsigner in
// test builds.
type wallet interface {
	Accounts(ctx context.Context) ([]account.ID, error)
	// Sign returns a personal_sign signature as 0x-hex.
	Sign(ctx context.Context, id account.ID, msg []byte) (string, error)
	Close() error
}

// errNoSession means there is no WalletConnect session on disk.
var errNoSession = errors.New("no wallet is paired; run: wssh pair")

// openWallet returns the signer. With pair set, a missing session starts
// pairing (QR code on stderr) instead of failing.
var openWallet = func(ctx context.Context, cfg *config.Config, pair bool, status io.Writer) (wallet, error) {
	if devsigner.Enabled {
		return devsigner.New()
	}
	return openWalletConnect(ctx, cfg, pair, status)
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

// normalizeSignature turns a wallet's personal_sign result into the token
// form: 0x + 130 lowercase hex digits with v in {27, 28}.
func normalizeSignature(sig string) (string, error) {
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
