//go:build linux && !android

package engine

import (
	"context"
	_ "embed"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"github.com/ifloppy/chat-with-cli/internal/ownerdesktop"
)

//go:embed testdata/desktop_consent_fixture.py
var consentFixture string

func TestCurrentDesktopLocalConsent(t *testing.T) {
	if os.Getenv("CWC_CURRENT_DESKTOP_CONSENT") != "1" {
		t.Skip("use scripts/test-current-desktop.sh --consent")
	}
	if os.Getenv("CWC_CURRENT_DESKTOP_FIXTURE") != "1" || os.Getenv("XDG_RUNTIME_DIR") != "/run/test" || os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "" || os.Getenv("DBUS_SESSION_BUS_ADDRESS") == "" {
		t.Fatal("private namespace required")
	}
	t.Setenv("XDG_SESSION_TYPE", "wayland")
	for _, mode := range []string{"reject", "timeout", "wrong-lease", "portal-denied", "pending-stop", "stop", "hide", "display-added", "resized", "stalled", "engine-end", "revoked"} {
		t.Run(mode, func(t *testing.T) {
			portal := newPortalStub(t, "BLUE", mode == "portal-denied")
			e := testDesktopSource(t).engine
			id, err := deviceidentity.Generate()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			defer cancel()
			var revoked atomic.Bool
			b := PrivateDesktopBinding{Enabled: true, Origin: "https://private.invalid", OwnerID: "owner", ConnectionID: "test-connection", Active: func() bool { return !revoked.Load() }}
			now := time.Now()
			c := deviceidentity.OwnerChallenge{Origin: b.Origin, OwnerID: b.OwnerID, Route: "id/" + id.ID(), ConnectionID: b.ConnectionID, BrowserID: "test-browser", GrantID: "test-grant",
				Purpose: deviceidentity.CurrentDesktop, AllowInput: true, ConfirmBy: now.Add(10 * time.Second).Unix(), ExpiresAt: now.Add(time.Minute).Unix()}
			if mode == "timeout" {
				c.ConfirmBy = now.Add(2 * time.Second).Unix()
			}
			const token = "test-only-agent-credential"
			if d, err := e.RequestPrivateDesktop(ctx, b, c, id, token); err == nil {
				d.Close()
				t.Fatal("missing Wayland display accepted")
			}
			reader, writer, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			defer writer.Close()
			var promptCount atomic.Int32
			launch := func(parent context.Context) (*exec.Cmd, error) {
				promptCount.Add(1)
				cmd := exec.CommandContext(parent, "/usr/bin/python3", "-I", "-B", "-u", "-c", consentWindow+"\n"+consentFixture, mode)
				cmd.ExtraFiles = []*os.File{reader}
				cmd.Env = []string{"PATH=/usr/bin", "XDG_RUNTIME_DIR=/run/test", "LANG=C.UTF-8", "HOME=/home/test", "QT_QPA_PLATFORM=offscreen"}
				cmd.Stderr = os.Stderr
				return cmd, nil
			}
			for _, change := range []func(*PrivateDesktopBinding, *deviceidentity.OwnerChallenge){
				func(cfg *PrivateDesktopBinding, _ *deviceidentity.OwnerChallenge) { cfg.Enabled = false },
				func(cfg *PrivateDesktopBinding, _ *deviceidentity.OwnerChallenge) { cfg.ConnectionID = "other" },
				func(_ *PrivateDesktopBinding, ch *deviceidentity.OwnerChallenge) {
					ch.Purpose = deviceidentity.OwnerShell
				},
				func(_ *PrivateDesktopBinding, ch *deviceidentity.OwnerChallenge) { ch.ProjectWrite = true },
				func(_ *PrivateDesktopBinding, ch *deviceidentity.OwnerChallenge) {
					ch.ConfirmBy = now.Add(-time.Second).Unix()
				},
			} {
				cfg, bad := b, c
				change(&cfg, &bad)
				if d, err := e.requestPrivateDesktop(ctx, cfg, bad, id, token, launch); err == nil || promptCount.Load() != 0 {
					if d != nil {
						d.Close()
					}
					t.Fatal("prompted for invalid challenge")
				}
			}
			d, err := e.requestPrivateDesktop(ctx, b, c, id, token, launch)
			noStream := func() {
				portal.mu.Lock()
				defer portal.mu.Unlock()
				if len(portal.files) != 0 {
					t.Fatal("screen acquired before both approvals")
				}
			}
			noStream()
			if mode == "reject" || mode == "timeout" {
				if err == nil || d != nil || promptCount.Load() != 1 {
					t.Fatal("missing approval still produced a signature")
				}
				return
			}
			if err != nil {
				t.Fatal("approval failed", err)
			}
			defer d.Close()
			proof, ok := d.Proof()
			if !ok || !c.Verify(id.PublicKey(), proof) || proof.Fingerprint != deviceidentity.TokenFingerprint(token) {
				t.Fatal("missing signed decision")
			}
			if _, ok := d.Proof(); ok {
				t.Fatal("released a second signature")
			}
			if duplicate, err := e.requestPrivateDesktop(ctx, b, c, id, token, launch); err == nil || duplicate != nil || promptCount.Load() != 1 {
				t.Fatal("second simultaneous prompt")
			}
			scope := ownerdesktop.Scope{UserID: c.OwnerID, Route: c.Route, ConnectionID: c.ConnectionID, BrowserID: c.BrowserID, GrantID: c.GrantID}
			resource := ownerdesktop.Resource{Enabled: true, OwnerID: c.OwnerID, Route: c.Route, ConnectionID: c.ConnectionID, VerifiedKey: id.PublicKey()}
			var used atomic.Bool
			lease := ownerdesktop.Lease{Scope: scope, Lifetime: ctx, ExpiresAt: time.Unix(c.ExpiresAt, 0),
				Allowed: func(s ownerdesktop.Scope) bool { return s == scope },
				Consume: func(s ownerdesktop.Scope) bool { return s == scope && used.CompareAndSwap(false, true) }}
			if mode == "wrong-lease" {
				lease.Scope.BrowserID = "unrelated"
			}
			if mode == "pending-stop" {
				waiting := make(chan struct{})
				portal.mu.Lock()
				portal.awaitStart = waiting
				portal.mu.Unlock()
				opened := make(chan error, 1)
				go func() { _, err := d.Open(ctx, resource, lease); opened <- err }()
				select {
				case <-waiting:
				case <-time.After(2 * time.Second):
					t.Fatal("chooser did not open")
				}
				if _, err := writer.Write([]byte("q")); err != nil {
					t.Fatal(err)
				}
				select {
				case err := <-opened:
					if err == nil {
						t.Fatal("opened after cancellation")
					}
				case <-time.After(2500 * time.Millisecond):
					t.Fatal("pending chooser survived GUI stop")
				}
				noStream()
				return
			}
			control, err := d.Open(ctx, resource, lease)
			if mode == "portal-denied" || mode == "wrong-lease" {
				if err == nil || control != nil {
					t.Fatal("unapproved stream opened")
				}
				noStream()
				return
			}
			if err != nil {
				t.Fatal("portal open", err)
			}
			if duplicate, err := d.Open(ctx, resource, lease); err == nil || duplicate != nil {
				t.Fatal("approval reused")
			}
			raw, receipt, err := control.Frame(ctx, scope)
			if err != nil || len(raw) == 0 || receipt == "" {
				t.Fatal("frame unavailable")
			}
			switch mode {
			case "engine-end":
				e.EndRemoteSession()
			case "revoked":
				revoked.Store(true)
			default:
				if _, err := writer.Write([]byte("q")); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case <-d.Done():
			case <-time.After(3500 * time.Millisecond):
				t.Fatal("window loss did not stop the screen")
			}
			if _, ok := d.Proof(); ok {
				t.Fatal("consent survived local stop")
			}
			if control.Input(ctx, scope, receipt, ownerdesktop.Input{Op: "key", Key: "a"}) == nil || len(portal.events) != 0 {
				t.Fatal("input survived local stop")
			}
			select {
			case <-control.Done():
			default:
				t.Fatal("provider cleanup unfinished")
			}
		})
	}
}
