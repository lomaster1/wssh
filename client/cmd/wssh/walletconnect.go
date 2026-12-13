package main

import (
	"context"
	"errors"
	"io"

	"github.com/lomaster1/wssh/client/internal/config"
)

// openWalletConnect loads the WalletConnect session (pairing if allowed).
// Replaced by the client/internal/wc implementation.
func openWalletConnect(_ context.Context, _ *config.Config, pair bool, _ io.Writer) (wallet, error) {
	if !pair {
		return nil, errNoSession
	}
	return nil, errors.New("WalletConnect is not implemented yet")
}

func unpairWalletConnect(context.Context, *config.Config, io.Writer) error {
	return errors.New("WalletConnect is not implemented yet")
}
