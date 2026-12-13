package bridge

import (
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// OpenBrowser starts the user's browser on url without waiting for it:
// $BROWSER if set (a command name, no arguments), else xdg-open on Linux
// and the BSDs, open on macOS.
func OpenBrowser(url string) error {
	name := strings.TrimSpace(os.Getenv("BROWSER"))
	if name == "" {
		switch runtime.GOOS {
		case "darwin":
			name = "open"
		case "windows":
			return errors.New("opening a browser is not supported on Windows")
		default:
			name = "xdg-open"
		}
	}
	// $BROWSER may be a colon-separated list; take the first entry.
	name, _, _ = strings.Cut(name, ":")
	cmd := exec.Command(name, url)
	// The browser must not draw on ssh's terminal.
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, nil, nil
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
