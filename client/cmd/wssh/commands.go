package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os/user"
	"strings"

	"github.com/lomaster1/wssh/client/internal/config"
	"github.com/lomaster1/wssh/client/internal/installcmd"
	"github.com/lomaster1/wssh/shared/account"
)

func (a *app) cmdShowFingerprint(g globalFlags, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: wssh show-fingerprint [ssh options] [user@]host")
	}
	t, err := resolveTarget(g, args)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.stdout, "server: %s\nhost:   %s\nuser:   %s\nknown_hosts name: %s\n", t.server, t.host, t.user, t.dest.LookupName())
	return nil
}

func (a *app) cmdAccounts(_ globalFlags, args []string) error {
	if len(args) != 0 {
		return errors.New("usage: wssh accounts")
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ctx := context.Background()
	w, err := openWallet(ctx, cfg, false, a.stderr)
	if err != nil {
		return err
	}
	defer w.Close()
	ids, err := w.Accounts(ctx)
	if err != nil {
		return err
	}
	for _, id := range ids {
		mark := ""
		if def, err := account.Parse(cfg.DefaultAccount); err == nil && def == id {
			mark = "  (default)"
		}
		fmt.Fprintf(a.stdout, "%s%s\n", id, mark)
	}
	return nil
}

// installCmdOptions parses `wssh install-cmd` options (SPEC 6.8).
func installCmdOptions(args []string, stderr io.Writer) (installcmd.Options, []string, bool, error) {
	fs := flag.NewFlagSet("install-cmd", flag.ContinueOnError)
	fs.SetOutput(stderr)
	o := installcmd.Options{}
	var accounts multiFlag
	var all bool
	fs.StringVar(&o.User, "user", "", "server login whose allowlist is filled (default: your local user name)")
	fs.Var(&accounts, "account", "address from the wallet session to add (repeatable; default: default_account or the only account)")
	fs.BoolVar(&all, "all", false, "add every account of the wallet session")
	fs.StringVar(&o.Auth, "auth", "2fa", "login scheme passed to install.sh: 2fa, wallet or either")
	fs.StringVar(&o.Flow, "flow", "", "signature flow passed to install.sh: client or server (default: install.sh's default)")
	fs.StringVar(&o.Breakglass, "breakglass-user", "", "emergency user (SSH key only) passed to install.sh")
	fs.BoolVar(&o.AddOnly, "add-only", false, "only add the address to an already configured server")
	fs.BoolVar(&o.Inspect, "inspect", false, "download, inspect, then run, instead of piping into bash")
	if err := fs.Parse(args); err != nil {
		return o, nil, false, err
	}
	if fs.NArg() != 0 {
		return o, nil, false, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if all && len(accounts) > 0 {
		return o, nil, false, errors.New("use either --account or --all")
	}
	return o, accounts, all, nil
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func (a *app) cmdInstallCmd(g globalFlags, args []string) error {
	o, picked, all, err := installCmdOptions(args, a.stderr)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	if err != nil {
		return err
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ctx := context.Background()
	w, err := openWallet(ctx, cfg, false, a.stderr)
	if err != nil {
		return err
	}
	defer w.Close()
	session, err := w.Accounts(ctx)
	if err != nil {
		return err
	}
	switch {
	case all:
		o.Addresses = session
	case len(picked) > 0:
		for _, p := range picked {
			id, err := chooseAccount(session, p, "")
			if err != nil {
				return err
			}
			o.Addresses = append(o.Addresses, id)
		}
	default:
		id, err := chooseAccount(session, g.account, cfg.DefaultAccount)
		if err != nil {
			return fmt.Errorf("%w (or use --all)", err)
		}
		o.Addresses = []account.ID{id}
	}
	return a.printInstallCmd(cfg, o)
}

func (a *app) printInstallCmd(cfg *config.Config, o installcmd.Options) error {
	if o.User == "" {
		u, err := user.Current()
		if err != nil {
			return fmt.Errorf("cannot find your user name: %w; pass --user NAME", err)
		}
		o.User = u.Username
	}
	o.BaseURL = releaseBaseURL
	if cfg.ReleaseBaseURL != "" {
		o.BaseURL = cfg.ReleaseBaseURL
	}
	o.Version = version
	cmd, warnings, err := installcmd.Build(o)
	if err != nil {
		return err
	}
	for _, w := range warnings {
		fmt.Fprintf(a.stderr, "wssh: warning: %s\n", w)
	}
	fmt.Fprint(a.stdout, cmd)
	return nil
}

func (a *app) cmdPair(_ globalFlags, args []string) error {
	if len(args) != 0 {
		return errors.New("usage: wssh pair")
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ctx := context.Background()
	w, err := openWallet(ctx, cfg, true, a.stderr)
	if err != nil {
		return err
	}
	defer w.Close()
	ids, err := w.Accounts(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.stderr, "wssh: paired: %s\n\nRun this on the server to install wssh and allow this wallet:\n\n", listIDs(ids))
	if len(ids) == 0 {
		return nil
	}
	id := ids[0]
	if def, err := account.Parse(cfg.DefaultAccount); err == nil {
		for _, x := range ids {
			if x == def {
				id = x
			}
		}
	}
	if err := a.printInstallCmd(cfg, installcmd.Options{Auth: "2fa", Addresses: []account.ID{id}}); err != nil {
		return err
	}
	fmt.Fprintln(a.stderr, "\nOptions (other login, scheme, emergency user): wssh install-cmd --help")
	return nil
}

func (a *app) cmdUnpair(_ globalFlags, args []string) error {
	if len(args) != 0 {
		return errors.New("usage: wssh unpair")
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	return unpairWalletConnect(context.Background(), cfg, a.stderr)
}
