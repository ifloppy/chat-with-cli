package main

import (
	"flag"
	"github.com/ifloppy/chat-with-cli/internal/agent"
	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"github.com/ifloppy/chat-with-cli/internal/engine"
	"github.com/ifloppy/chat-with-cli/internal/oauthserver"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
	"testing"
)

func TestPrivateDesktopRequiresSeparateFlags(t *testing.T) {
	fs := flag.NewFlagSet("fixture", flag.ContinueOnError)
	var explicit privateDesktopFlags
	explicit.flags(fs, false)
	if c, err := explicit.relay("", "", false, true); err != nil || c.Enabled {
		t.Fatal("relay registered implicitly")
	}
	if err := explicit.device(nil, approvalAllowAll, "all"); err != nil {
		t.Fatal("ordinary Agent affected")
	}
	id, err := deviceidentity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	const origin = "https://private.example.test"
	const owner = "owner-id"
	if err := fs.Parse([]string{"--private-desktop", "--private-desktop-owner=" + owner, "--private-desktop-device=id/" + id.ID()}); err != nil {
		t.Fatal(err)
	}
	if c, err := explicit.relay(origin, oauthserver.ModePrivate, true, false); err != nil || !c.Enabled || c.OwnerID != owner || c.Route != "id/"+id.ID() {
		t.Fatal("private relay", err)
	}
	for _, test := range []struct {
		url, mode      string
		pinned, legacy bool
	}{
		{defaultPublicRelayURL, oauthserver.ModePrivate, true, false},
		{origin, oauthserver.ModePublic, true, false},
		{origin, oauthserver.ModePrivate, false, false},
		{origin, oauthserver.ModePrivate, true, true},
		{"http://private.example.test", oauthserver.ModePrivate, true, false},
		{origin + "/path", oauthserver.ModePrivate, true, false},
		{"https://owner@private.example.test", oauthserver.ModePrivate, true, false},
	} {
		if _, err := explicit.relay(test.url, test.mode, test.pinned, test.legacy); err == nil {
			t.Fatal("invalid deployment accepted")
		}
	}
	if !workbenchPlatform() {
		return
	}
	state := t.TempDir()
	e, err := engine.New(engine.Config{Roots: []string{t.TempDir()}, StateDir: state, AllowComputerControl: true, AllowScreen: true, KillSwitchPath: state + "/STOP"})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	build := func() *agent.Client { return &agent.Client{Engine: e, URL: origin, Identity: id, DeviceID: id.ID()} }
	c := build()
	if err := explicit.device(c, approvalConfigured, "desktop-computer-use"); err != nil || c.PrivateDesktop == nil || c.PrivateDesktop.OwnerID != owner {
		t.Fatal("dedicated private Agent", err)
	}
	for _, bad := range []func(*agent.Client){
		func(c *agent.Client) { c.Identity = nil },
		func(c *agent.Client) { c.DeviceID = "other" },
		func(c *agent.Client) { c.Token = "legacy" },
		func(c *agent.Client) { c.URL = defaultPublicRelayURL },
		func(c *agent.Client) { c.Workbench = protocol.WorkbenchHandlers{protocol.WorkbenchDesktop: nil} },
	} {
		c := build()
		bad(c)
		if explicit.device(c, approvalConfigured, "desktop-computer-use") == nil || c.PrivateDesktop != nil {
			t.Fatal("invalid Agent enabled")
		}
	}
	if explicit.device(build(), approvalAllowAll, "desktop-computer-use") == nil || explicit.device(build(), approvalConfigured, "all") == nil || explicit.device(build(), approvalAsk, "desktop-computer-use") == nil {
		t.Fatal("ordinary permission mode enabled desktop")
	}
}
