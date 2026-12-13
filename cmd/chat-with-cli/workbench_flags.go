package main

import (
	"errors"
	"flag"
	"net/url"

	"github.com/ifloppy/chat-with-cli/internal/config"
	"github.com/ifloppy/chat-with-cli/internal/oauthserver"
)

type relayWorkbenchOptions struct {
	terminal bool
	desktop  bool
}

func (o *relayWorkbenchOptions) flags(fs *flag.FlagSet) {
	fs.BoolVar(&o.terminal, "workbench-terminal", false, "opt in to invite-only isolated Web terminals")
	fs.BoolVar(&o.desktop, "workbench-desktop", false, "opt in to invite-only dedicated Web desktops")
}

func (o *relayWorkbenchOptions) read(fs *flag.FlagSet, v config.Values) {
	if !flagWasSet(fs, "workbench-terminal") {
		o.terminal = v.Bool(false, "relay.workbench_terminal")
	}
	if !flagWasSet(fs, "workbench-desktop") {
		o.desktop = v.Bool(false, "relay.workbench_desktop")
	}
}

func (o relayWorkbenchOptions) enabled() bool {
	return o.terminal || o.desktop
}

func (o relayWorkbenchOptions) validate(mode, publicURL string) error {
	if !o.enabled() {
		return nil
	}
	u, err := url.Parse(publicURL)
	if err != nil || u.Scheme != "https" || u.Host == "" ||
		u.User != nil || mode != oauthserver.ModePublic {
		return errors.New("workbench requires a public Relay HTTPS account origin")
	}
	return nil
}
