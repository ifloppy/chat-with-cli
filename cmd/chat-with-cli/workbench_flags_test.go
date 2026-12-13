package main

import (
	"flag"
	"testing"

	"github.com/ifloppy/chat-with-cli/internal/config"
	"github.com/ifloppy/chat-with-cli/internal/oauthserver"
)

func TestRelayWorkbenchOptionsFailClosed(t *testing.T) {
	const origin = "https://relay.example.test"
	tests := []struct {
		label, mode, url string
		opt              relayWorkbenchOptions
		ok               bool
	}{
		{"default stays off", "", "", relayWorkbenchOptions{}, true},
		{"terminal opt in", oauthserver.ModePublic, origin, relayWorkbenchOptions{terminal: true}, true},
		{"desktop opt in", oauthserver.ModePublic, origin, relayWorkbenchOptions{desktop: true}, true},
		{"legacy token Relay", oauthserver.ModePublic, "", relayWorkbenchOptions{terminal: true}, false},
		{"private mode", oauthserver.ModePrivate, origin, relayWorkbenchOptions{terminal: true}, false},
		{"insecure control", oauthserver.ModePublic, "http://relay.example.test", relayWorkbenchOptions{terminal: true}, false},
	}
	for _, x := range tests {
		t.Run(x.label, func(t *testing.T) {
			if err := x.opt.validate(x.mode, x.url); (err == nil) != x.ok {
				t.Fatalf("valid=%v, error %v", x.ok, err)
			}
		})
	}
}

func TestRelayWorkbenchFlagsDefaultOff(t *testing.T) {
	var o relayWorkbenchOptions
	fs := flag.NewFlagSet("relay", flag.ContinueOnError)
	o.flags(fs)
	if err := fs.Parse(nil); err != nil {
		t.Fatal(err)
	}
	var values config.Values
	o.read(fs, values)
	if o.enabled() {
		t.Fatal("workbench enabled without explicit settings")
	}
}
