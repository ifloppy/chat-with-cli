package main

import (
	"flag"
	"testing"

	"github.com/ifloppy/chat-with-cli/internal/oauthserver"
)

func TestPrivateTerminalFlags(t *testing.T) {
	for _, device := range []bool{false, true} {
		fs := flag.NewFlagSet("terminal", flag.ContinueOnError)
		var o privateTerminalFlags
		o.flags(fs, device)
		if err := fs.Parse([]string{"--private-terminal-write"}); err != nil {
			t.Fatal(err)
		}
		if o.enabled {
			t.Fatal("write option silently opted in")
		}
		if cfg, err := o.relay("", "", false, true); err != nil || cfg.Enabled {
			t.Fatal("default enabled relay")
		}
	}
	o := privateTerminalFlags{enabled: true, route: "id/device", owner: "fixture"}
	for _, v := range []struct {
		origin, mode   string
		pinned, legacy bool
	}{
		{"", oauthserver.ModePrivate, true, false},
		{"http://relay.test", oauthserver.ModePrivate, true, false},
		{defaultPublicRelayURL, oauthserver.ModePrivate, true, false},
		{"https://relay.test", oauthserver.ModePublic, true, false},
		{"https://relay.test", oauthserver.ModePrivate, false, false},
		{"https://relay.test", oauthserver.ModePrivate, true, true},
	} {
		if cfg, err := o.relay(v.origin, v.mode, v.pinned, v.legacy); err == nil || cfg.Enabled {
			t.Fatalf("invalid Relay enabled: %+v", v)
		}
	}
	if cfg, err := o.relay("https://relay.test", oauthserver.ModePrivate, true, false); err != nil || !cfg.Enabled || cfg.ProjectWrite {
		t.Fatal("private read-only registration failed", err)
	}
}
