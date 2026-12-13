//go:build linux && !android

package agent

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"github.com/ifloppy/chat-with-cli/internal/engine"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
)

func TestPrivateTerminalRequiresSignedSocketAndExactApproval(t *testing.T) {
	key, err := deviceidentity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	project := t.TempDir()
	e, err := engine.New(engine.Config{StateDir: t.TempDir(), Roots: []string{project}, AllowExec: true, ExecSandbox: "landlock"})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	c := Client{Engine: e, DeviceID: key.ID(), Identity: key, URL: "https://private.test", TokenProvider: func(context.Context) (string, error) { return "socket", nil }}
	if c.ownerShellSocket("socket") != nil {
		t.Fatal("enabled without separate opt-in")
	}
	prompts := 0
	c.PrivateTerminal = &PrivateTerminalConfig{Root: project, OwnerID: "owner", Confirm: func(context.Context, deviceidentity.OwnerChallenge) bool { prompts++; return false }}
	c.Token = "legacy"
	if c.ownerShellSocket("legacy") != nil {
		t.Fatal("legacy credential accepted")
	}
	c.Token = ""
	socket := c.ownerShellSocket("socket")
	if socket == nil {
		t.Fatal("synthetic signed device declined")
	}
	ctx := context.WithValue(t.Context(), ownerSocketKey{}, socket)
	c.OnToolCall = func(ToolCall) { t.Fatal("private bytes visible to MCP observer") }
	ch := deviceidentity.OwnerChallenge{Origin: c.URL, OwnerID: "owner", Route: "id/" + key.ID(), Purpose: deviceidentity.OwnerShell, AllowInput: true,
		ConnectionID: "connection", BrowserID: "browser", GrantID: "grant", ConfirmBy: time.Now().Unix() + 45, ExpiresAt: time.Now().Unix() + 120}
	deny := func(ctx context.Context, scope deviceidentity.OwnerChallenge, op protocol.OwnerShellOp) {
		t.Helper()
		raw, _ := json.Marshal(protocol.OwnerShellFrame{Scope: scope, Op: op})
		if response := c.handle(ctx, protocol.Request{ID: "test", Method: protocol.OwnerShellMethod, Args: raw}); response.Error == "" {
			t.Fatal("unauthorized operation succeeded")
		}
	}
	deny(t.Context(), ch, protocol.ShellConsent)
	deny(ctx, ch, protocol.ShellOpen)
	for _, change := range []func(*deviceidentity.OwnerChallenge){
		func(c *deviceidentity.OwnerChallenge) { c.ProjectWrite = true },
		func(c *deviceidentity.OwnerChallenge) { c.Origin = "https://another.test" },
		func(c *deviceidentity.OwnerChallenge) { c.OwnerID = "guest" },
		func(c *deviceidentity.OwnerChallenge) { c.Route = "id/another-device" },
		func(c *deviceidentity.OwnerChallenge) { c.Purpose = deviceidentity.CurrentDesktop },
	} {
		bad := ch
		change(&bad)
		deny(ctx, bad, protocol.ShellConsent)
	}
	if prompts != 0 {
		t.Fatal("device prompted for invalid request")
	}
	deny(ctx, ch, protocol.ShellConsent)
	deny(ctx, ch, protocol.ShellOpen)
	if prompts != 1 {
		t.Fatal("local decline not honored")
	}
}
