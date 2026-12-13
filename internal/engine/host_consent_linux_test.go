//go:build linux && !android

package engine

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
)

// No real display, account, network or shell is used. A test subprocess
// reports a visible window, without sending the manual 'Y' signal.
func TestLocalHostApprovalVisibleStop(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("host terminal requires a non-root identity")
	}
	state := t.TempDir()
	e, err := New(Config{Roots: []string{t.TempDir()}, StateDir: state, AllowExec: true, AllowFileWrite: true, AllowComputerControl: true, AllowScreen: true, AllowAccessibility: true, ExecSandbox: "none", KillSwitchPath: filepath.Join(state, "STOP")})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	var generation atomic.Value
	generation.Store("local-1")
	h := &hostProvider{e: e, autoApprove: func() string { return generation.Load().(string) }}
	c := deviceidentity.OwnerChallenge{Origin: "https://fixture.invalid", Route: "id/test", Purpose: deviceidentity.HostShell, OwnerID: "owner", ConnectionID: "test", BrowserID: "browser", GrantID: "grant", ConfirmBy: time.Now().Unix() + 20, ExpiresAt: time.Now().Unix() + 60, AllowInput: true}
	h.prompt = func(ctx context.Context) (*exec.Cmd, error) { return exec.CommandContext(ctx, "/usr/bin/true"), nil }
	if approval, err := h.Request(ctx, c); err == nil || approval != nil {
		t.Fatal("automatic approval without visible window")
	}
	h.prompt = func(ctx context.Context) (*exec.Cmd, error) {
		return exec.CommandContext(ctx, os.Args[0], "-test.run=^TestApprovalHeartbeatFixture$", "--", "window"), nil
	}
	grant, err := h.Request(ctx, c)
	if err != nil || grant == nil || !grant.Active() {
		t.Fatal("preauthorized device did not accept visible control", err)
	}
	defer grant.Close()
	generation.Store("local-2")
	if grant.Active() {
		t.Fatal("old generation still active")
	}
	select {
	case <-grant.(*hostApproval).done:
	case <-time.After(time.Second):
		t.Fatal("changing local policy did not release visible control")
	}
}

func TestApprovalHeartbeatFixture(t *testing.T) {
	if os.Args[len(os.Args)-1] != "window" {
		return
	}
	_, _ = os.Stdout.Write([]byte("."))
	time.Sleep(5 * time.Second)
	os.Exit(1)
}
