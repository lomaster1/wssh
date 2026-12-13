package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/lomaster1/wssh/client/internal/config"
	"github.com/lomaster1/wssh/client/internal/wc"
	"github.com/lomaster1/wssh/shared/account"
)

// wcWallet is a WalletConnect session. Accounts come from session.json; the
// relay connection is opened only when something has to be signed.
type wcWallet struct {
	sess   *wc.Session
	opts   wc.Options
	client *wc.Client
}

func sessionPath() (string, error) {
	d, err := config.EnsureDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "session.json"), nil
}

func wcOptions(cfg *config.Config, path string, status io.Writer) wc.Options {
	return wc.Options{
		ProjectID: cfg.ProjectID,
		OnUpdate: func(s *wc.Session) {
			if s == nil {
				_ = os.Remove(path)
				fmt.Fprintln(status, "wssh: the wallet ended the WalletConnect session")
				return
			}
			if err := wc.SaveSession(path, s); err != nil {
				fmt.Fprintf(status, "wssh: warning: cannot save the session: %v\n", err)
			}
		},
	}
}

// openWalletConnect loads the session from disk; with pair set, a missing
// or ended session starts pairing (QR code on status).
func openWalletConnect(ctx context.Context, cfg *config.Config, pair bool, status io.Writer) (wallet, error) {
	path, err := sessionPath()
	if err != nil {
		return nil, err
	}
	opts := wcOptions(cfg, path, status)
	s, err := wc.LoadSession(path)
	switch {
	case err == nil && s.Expiry > time.Now().Unix()+60:
		return &wcWallet{sess: s, opts: opts}, nil
	case err == nil:
		_ = os.Remove(path)
		if !pair {
			return nil, wc.ErrSessionEnded
		}
		fmt.Fprintln(status, "wssh: the WalletConnect session has expired; connect the wallet again")
	case errors.Is(err, os.ErrNotExist):
		if !pair {
			return nil, errNoSession
		}
	default:
		return nil, err
	}

	c, err := wc.Pair(ctx, opts, func(uri string) {
		fmt.Fprintln(status, "wssh: scan this QR code with your wallet (MetaMask, Tangem, or any WalletConnect wallet):")
		wc.PrintQR(status, uri)
		fmt.Fprintf(status, "\nor paste this URI into the wallet:\n\n%s\n\nwssh: waiting for the wallet to approve (up to %s)…\n", uri, wc.ProposalTTL)
	})
	if err != nil {
		return nil, err
	}
	s = c.Session()
	if err := wc.SaveSession(path, s); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("cannot save the session: %w", err)
	}
	name := s.Peer.Name
	if name == "" {
		name = "the wallet"
	}
	fmt.Fprintf(status, "wssh: connected to %s; session saved to %s\n", name, path)
	return &wcWallet{sess: s, opts: opts, client: c}, nil
}

func (w *wcWallet) Accounts(context.Context) ([]account.ID, error) {
	var ids []account.ID
	for _, a := range w.sess.ParsedAccounts() {
		ids = append(ids, a.ID)
	}
	return ids, nil
}

func (w *wcWallet) Sign(ctx context.Context, id account.ID, msg []byte) (signed, error) {
	var acct *wc.Account
	for _, a := range w.sess.ParsedAccounts() {
		if a.ID == id {
			acct = &a
			break
		}
	}
	if acct == nil {
		return signed{}, fmt.Errorf("%s is not in the wallet session", id)
	}
	if w.client == nil {
		c, err := wc.Open(ctx, w.opts, w.sess)
		if err != nil {
			return signed{}, err
		}
		w.client = c
	}
	var sig string
	var err error
	if id.Namespace == account.NamespaceSolana {
		sig, err = w.client.SolanaSignMessage(ctx, acct.ChainID, acct.Address, msg)
	} else {
		sig, err = w.client.PersonalSign(ctx, acct.ChainID, acct.Address, msg)
	}
	return signed{ID: id, Sig: sig}, err
}

func (w *wcWallet) Close() error {
	if w.client != nil {
		return w.client.Close()
	}
	return nil
}

// unpairWalletConnect tells the wallet the session is over and deletes it.
func unpairWalletConnect(ctx context.Context, cfg *config.Config, status io.Writer) error {
	path, err := sessionPath()
	if err != nil {
		return err
	}
	s, err := wc.LoadSession(path)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(status, "wssh: no wallet is paired")
		return nil
	}
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if c, err := wc.Open(ctx, wcOptions(cfg, path, status), s); err == nil {
		if err := c.Disconnect(ctx); err != nil {
			fmt.Fprintf(status, "wssh: warning: could not notify the wallet: %v\n", err)
		}
		_ = c.Close()
	} else if !errors.Is(err, wc.ErrSessionEnded) {
		fmt.Fprintf(status, "wssh: warning: could not notify the wallet: %v\n", err)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	fmt.Fprintln(status, "wssh: wallet session removed")
	return nil
}
