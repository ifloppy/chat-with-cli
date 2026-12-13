package main

import (
	"flag"
	"github.com/ifloppy/chat-with-cli/internal/agent"
	"github.com/ifloppy/chat-with-cli/internal/config"
	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"github.com/ifloppy/chat-with-cli/internal/engine"
	"testing"
)

func TestHostDesktopSeparateOptIn(t *testing.T) {
	fs := flag.NewFlagSet("fixture", flag.ContinueOnError)
	f := addHostDesktopFlags(fs, true)
	f.read(fs, config.Values{"agent.profile": "\"all\"", "agent.workbench_desktop": "true", "agent.host_terminal": "true"}, true)
	if f.enabled || f.device(nil, approvalConfigured, "all", nil) != nil {
		t.Fatal("inherited authorization")
	}
	if !workbenchPlatform() {
		return
	}
	identity, err := deviceidentity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	const origin = "https://example.test"
	v := config.Values{"agent.host_desktop": "true", "agent.host_desktop_owner": "\"owner\"", "agent.host_desktop_origin": "\"" + origin + "\""}
	f.read(fs, v, true)
	if !f.enabled {
		t.Fatal("explicit setting ignored")
	}
	state := t.TempDir()
	e, err := engine.New(engine.Config{StateDir: state, Roots: []string{t.TempDir()}, KillSwitchPath: state + "/STOP", AllowComputerControl: true})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	build := func() *agent.Client {
		return &agent.Client{Engine: e, URL: origin, DeviceID: identity.ID(), Identity: identity}
	}
	c := build()
	if err := f.device(c, approvalConfigured, "desktop-computer-use", v); err != nil || c.HostDesktop == nil {
		t.Fatal("explicit pin", err)
	}
	for _, change := range []func(*agent.Client){
		func(c *agent.Client) { c.URL = "https://other.invalid" },
		func(c *agent.Client) { c.Identity = nil },
		func(c *agent.Client) { c.Token = "legacy" },
		func(c *agent.Client) { c.PrivateDesktop = &agent.PrivateDesktopConfig{OwnerID: "owner"} },
		func(c *agent.Client) { c.HostTerminal = &agent.HostTerminalConfig{OwnerID: "other"} },
	} {
		c := build()
		change(c)
		if f.device(c, approvalConfigured, "all", v) == nil || c.HostDesktop != nil {
			t.Fatal("invalid opt-in")
		}
	}
	if f.device(build(), approvalAllowAll, "all", v) == nil {
		t.Fatal("allow-all inherited desktop")
	}
	v["agent.allow_computer_use"] = "false"
	if f.device(build(), approvalConfigured, "all", v) == nil {
		t.Fatal("opt-out ignored")
	}
	if err := fs.Parse([]string{"--host-desktop=false"}); err != nil {
		t.Fatal(err)
	}
	f.read(fs, v, true)
	if f.enabled {
		t.Fatal("explicit flag off ignored")
	}
}
