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
		fmt.Fprintln(fs.Output(), "Usage: cwc agent clipboard [--config FILE] [--state-dir DIR] termux-enable|disable|pair|unpair")
		fmt.Fprintln(fs.Output(), "  termux-enable: opt in locally to the official termux-clipboard-set command")
		fmt.Fprintln(fs.Output(), "  disable: turn off clipboard writing (both backends)")
		fmt.Fprintln(fs.Output(), "  pair/unpair: pair or remove the optional CWC Clipboard companion")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	action := fs.Arg(0)
	if fs.NArg() != 1 || (action != "termux-enable" && action != "disable" && action != "pair" && action != "unpair") {
		fs.Usage()
		return errors.New("invalid clipboard action")
	}
	if runtime.GOOS != "android" {
		return errors.New("clipboard configuration requires Android Termux")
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
	modePath := filepath.Join(statePath, engine.ClipboardModeFile)
	switch action {
	case "disable":
		if err := writePrivateCredential(modePath, engine.ClipboardModeOff); err != nil {
			return err
		}
		fmt.Println("Remote clipboard writes disabled. Reconnect Agent to hide the tool from its capability list.")
		return nil
	case "unpair":
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		fmt.Println("CWC Clipboard app pairing removed. Tap 解除配对 in that app to revoke its code. Use 'clipboard disable' to also disable the Termux mode.")
		return nil
	}
	if !term.IsTerminal(os.Stdin.Fd()) {
		return errors.New("clipboard opt-in requires an interactive terminal on the phone")
	}
	if action == "termux-enable" {
		if err := engine.CheckTermuxClipboardHelper(); err != nil {
			return err
		}
		if err := writePrivateCredential(modePath, engine.ClipboardModeTermux); err != nil {
			return err
		}
		fmt.Println("Termux clipboard writes enabled. The official Termux:API add-on attempts to read the old clipboard internally before writing; CWC does not receive it.")
		fmt.Println("Reconnect your enrolled Agent with computer control. No CWC Clipboard APK or per-write tap required in this mode. Use 'cwc agent clipboard disable' to revoke.")
		return nil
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
	if err := writePrivateCredential(modePath, engine.ClipboardModeAPK); err != nil {
		return err
	}
	fmt.Println("CWC Clipboard companion selected. Reconnect your OAuth Agent with computer control, then tap 接收一次 in the companion.")
	return nil
}
