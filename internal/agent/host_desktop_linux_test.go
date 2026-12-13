//go:build linux && !android

package agent

import (
	"context"
	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"github.com/ifloppy/chat-with-cli/internal/engine"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
	"strings"
	"testing"
	"time"
)

// Test only admission; never ask the compositor to grant access here.
func TestHostDesktopAdmissionDoesNotTakeOver(t *testing.T) {
	key, err := deviceidentity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	state := t.TempDir()
	e, err := engine.New(engine.Config{StateDir: state, Roots: []string{t.TempDir()}, KillSwitchPath: state + "/STOP", AllowComputerControl: true})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	const origin = "https://owner.example.test"
	pin := &HostDesktopConfig{OwnerID: "owner", Origin: origin}
	c := &Client{Engine: e, HostDesktop: pin, URL: origin, DeviceID: key.ID(), Identity: key, TokenProvider: func(context.Context) (string, error) { return "temporary", nil }}
	id := strings.Repeat("a", 32)
	raw := t.Context()
	if currentDesktopLink(c.hostDesktopLink(raw, "fixture", nil)) != nil {
		t.Fatal("no connection generation")
	}
	ctx := context.WithValue(raw, desktopLinkKey{}, id)
	shell := &ownerSocket{deciding: true}
	authorized := c.hostDesktopLink(ctx, "fixture", shell)
	s, ok := currentDesktopLink(authorized).(*hostDisplaySocket)
	if !ok {
		t.Fatal("signed socket unavailable")
	}
	now := time.Now()
	ch := deviceidentity.OwnerChallenge{Origin: origin, OwnerID: "owner", Route: "id/" + key.ID(), Purpose: deviceidentity.HostDesktop, AllowInput: true,
		ConnectionID: id, GrantID: "fixture-grant", BrowserID: "browser", ConfirmBy: now.Add(time.Minute).Unix(), ExpiresAt: now.Add(3 * time.Minute).Unix()}
	if s.begin(ch) != nil {
		t.Fatal("desktop granted during host shell approval")
	}
	shell.deciding = false
	shell.pending = ch
	if s.begin(ch) != nil {
		t.Fatal("desktop granted during pending terminal")
	}
	shell.pending = deviceidentity.OwnerChallenge{}
	shell.active = &ownerStream{}
	if s.begin(ch) != nil {
		t.Fatal("desktop granted during active terminal")
	}
	shell.active = nil
	pin.gate.RLock()
	if s.begin(ch) != nil {
		t.Fatal("desktop granted during normal call")
	}
	pin.gate.RUnlock()
	// The socket read loop handles cancellation before the scheduled
	// consent goroutine ever acquires the admission lock.
	s.abort(ch.GrantID)
	if s.begin(ch) != nil || s.begin(ch) != nil {
		t.Fatal("late consent opened after stop")
	}
	ch.GrantID = "next-grant"
	d := s.begin(ch)
	if d == nil {
		t.Fatal("idle admission failed")
	}
	if s.begin(ch) != nil {
		t.Fatal("duplicate admission")
	}
	if response := c.handle(authorized, protocol.Request{ID: "test", Method: "system_info"}); !strings.Contains(response.Error, "desktop in use") {
		t.Fatal("MCP entered desktop")
	}
	s.abort("other")
	if d.ctx.Err() != nil {
		t.Fatal("wrong request interrupted control")
	}
	s.abort(ch.GrantID)
	if d.ctx.Err() == nil {
		t.Fatal("owner cancellation ignored")
	}
	s.release(d, nil)
	if !pin.gate.TryRLock() {
		t.Fatal("ordinary calls permanently blocked")
	}
	pin.gate.RUnlock()
}
