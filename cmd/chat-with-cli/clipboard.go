package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/charmbracelet/x/term"
	"github.com/ifloppy/chat-with-cli/internal/config"
	"github.com/ifloppy/chat-with-cli/internal/engine"
	"github.com/ifloppy/chat-with-cli/internal/oauthclient"
)

// Only a local, non-echoing interactive prompt may collect a pairing code.
// Do not use a command argument, shell history, child-process env or MCP.
func runAgentClipboard(args []string) error {
	fs := flag.NewFlagSet("agent clipboard", flag.ContinueOnError)
	cfg := fs.String("config", oauthclient.DefaultConfigPath(), "Agent configuration")
	state := fs.String("state-dir", "", "use the same Agent state directory as connect")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: cwc agent clipboard [--config FILE] [--state-dir DIR] pair|unpair")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 1 || (fs.Arg(0) != "pair" && fs.Arg(0) != "unpair") {
		fs.Usage()
		return errors.New("invalid clipboard action")
	}
	if runtime.GOOS != "android" {
		return errors.New("clipboard pairing requires Android Termux")
	}
	if *state == "" {
		path, err := normalizeUserPath(*cfg)
		if err != nil {
			return err
		}
		v, err := config.LoadOptional(path)
		if err != nil {
			return err
		}
		*state = v.String(defaultAgentStateDir(), "agent.state_dir")
	}
	statePath, err := normalizeUserPath(*state)
	if err != nil || !filepath.IsAbs(statePath) {
		return errors.New("invalid Agent state directory")
	}
	path := filepath.Join(statePath, engine.ClipboardPairFile)
	if fs.Arg(0) == "unpair" {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		fmt.Println("Local pairing removed. Tap 解除配对 in the companion to revoke the code and stop reception.")
		return nil
	}
	if !term.IsTerminal(os.Stdin.Fd()) {
		return errors.New("pairing requires an interactive terminal on the phone")
	}
	fmt.Fprint(os.Stderr, "Paste the local CWC Clipboard pairing code (hidden): ")
	code, err := term.ReadPassword(os.Stdin.Fd())
	defer clear(code)
	fmt.Fprintln(os.Stderr)
	if err != nil || !engine.ValidClipboardPair(string(code)) {
		return errors.New("invalid clipboard pairing code")
	}
	if err := writePrivateCredential(path, string(code)); err != nil {
		return err
	}
	fmt.Println("Saved locally. Reconnect your OAuth Agent with computer control, then tap 接收一次 in the companion.")
	return nil
}
