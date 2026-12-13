package main

import (
	"flag"
	"testing"

	"github.com/ifloppy/chat-with-cli/internal/agent"
	"github.com/ifloppy/chat-with-cli/internal/config"
	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"github.com/ifloppy/chat-with-cli/internal/engine"
)

func TestHostTerminalLocalFlags(t *testing.T) {
	for _, tc := range []struct {
		args []string
		v    config.Values
		want bool
	}{
		{nil, config.Values{"agent.profile": "all", "agent.workbench_terminal": "true"}, false},
		{nil, config.Values{"agent.host_terminal": "true"}, true},
		{[]string{"--host-terminal=false"}, config.Values{"agent.host_terminal": "true"}, false},
		{[]string{"--host-terminal"}, nil, true},
	} {
		fs := flag.NewFlagSet("agent", flag.ContinueOnError)
		flags := addHostTerminalFlags(fs, true)
		if err := fs.Parse(tc.args); err != nil {
			t.Fatal(err)
		}
		flags.read(fs, tc.v, true)
		if flags.enabled != tc.want {
			t.Fatal("unexpected host opt-in")
		}
	}
}

func TestHostTerminalRestrictedProfileCannotOptIn(t *testing.T) {
	id, err := deviceidentity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	e, err := engine.New(engine.Config{Roots: []string{root}, StateDir: t.TempDir(), AllowFileWrite: true, AllowExec: true, ExecSandbox: "landlock"})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	c := &agent.Client{Engine: e, Identity: id, DeviceID: id.ID(), URL: "https://fixture.invalid"}
	f := hostTerminalFlags{enabled: true, owner: "fixture-owner"}
	for _, m := range []string{approvalConfigured, approvalAsk, approvalAllowAll} {
		for _, p := range []string{"read-only", "read-write", "custom", "all"} {
			if f.device(c, m, p, nil, 0) == nil || c.HostTerminal != nil {
				t.Fatal("enabled on restricted profile")
			}
		}
	}
}
