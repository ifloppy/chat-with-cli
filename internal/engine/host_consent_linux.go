//go:build linux && !android

package engine

import (
	"bufio"
	"context"
	_ "embed"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
)

//go:embed host_consent.py
var hostConsentWindow string

type hostProvider struct {
	e           *Engine
	account     hostAccount
	prompt      desktopPrompt
	pending     atomic.Bool
	autoApprove func() string
}

type hostApproval struct {
	h         *hostProvider
	ctx       context.Context
	cancel    context.CancelFunc
	done      chan struct{}
	confirmBy int64
	consumed  atomic.Bool
	autoID    string
}

func (h *hostProvider) EnabledFor(e *Engine) bool {
	if h == nil || e == nil || h.e != e || os.Getuid() == 0 || os.Getuid() != os.Geteuid() || e.killSwitchActive() {
		return false
	}
	c := e.cfg
	return c.AllowExec && c.AllowFileWrite && c.AllowComputerControl && c.AllowScreen && c.AllowAccessibility &&
		c.ExecSandbox == "none" && len(c.RedactLineTerms) == 0 && filepath.IsAbs(c.KillSwitchPath)
}

func (e *Engine) NewHostTerminal() (HostTerminal, error) {
	return e.NewHostTerminalWithApproval(nil)
}

// A saved opt-in waives the click only. Keep the same Wayland visibility,
// kill switch, owner checks, session lifetime and local stop button.
func (e *Engine) NewHostTerminalWithApproval(local func() string) (HostTerminal, error) {
	h := &hostProvider{e: e, autoApprove: local}
	if !h.EnabledFor(e) {
		return nil, errPrivatePTY
	}
	account, ok := currentHostAccount()
	if !ok {
		return nil, errPrivatePTY
	}
	h.account = account
	h.prompt = func(ctx context.Context) (*exec.Cmd, error) {
		return waylandPrompt(ctx, hostConsentWindow+"\napp, window=create_window()\nsys.exit(app.exec())\n")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	probe, err := waylandPrompt(ctx, "from PySide6.QtWidgets import QApplication, QLabel, QPushButton")
	if err != nil || probe.Run() != nil {
		return nil, errPrivatePTY
	}
	return h, nil
}

// The decision and its revocation signal stay on the device. A closed,
// hidden or nonresponsive window is a refusal, never an auto-approval.
func (h *hostProvider) Request(parent context.Context, c deviceidentity.OwnerChallenge) (HostApproval, error) {
	if parent == nil || parent.Err() != nil || !h.EnabledFor(h.e) || c.Purpose != deviceidentity.HostShell || !c.AllowInput || c.ProjectWrite ||
		len(c.BrowserID) < 6 || c.ConfirmBy <= time.Now().Unix() || c.ExpiresAt < c.ConfirmBy || c.ExpiresAt > time.Now().Unix()+300 {
		return nil, errPrivatePTY
	}
	for _, v := range []string{c.Origin, c.OwnerID, c.BrowserID, c.GrantID, c.ConnectionID, c.Route} {
		if len(v) == 0 || len(v) > 160 || strings.IndexFunc(v, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
			return nil, errPrivatePTY
		}
	}
	if !h.pending.CompareAndSwap(false, true) {
		return nil, errPrivatePTY
	}
	guard, release := h.e.WorkbenchContext(parent)
	ctx, cancel := context.WithDeadline(guard, time.Unix(c.ExpiresAt, 0))
	a := &hostApproval{h: h, ctx: ctx, cancel: cancel, done: make(chan struct{}), confirmBy: c.ConfirmBy}
	if h.autoApprove != nil {
		a.autoID = h.autoApprove()
	}
	approved := make(chan struct{})
	go func() {
		defer close(a.done)
		defer h.pending.Store(false)
		defer release()
		defer cancel()
		a.listen(c, approved)
	}()
	select {
	case <-ctx.Done():
	case <-approved:
		if a.Active() && a.approvalActive() {
			return a, nil
		}
	}
	a.Close()
	return nil, errPrivatePTY
}
func (a *hostApproval) approvalActive() bool { return a.autoID == "" || a.h.autoApprove() == a.autoID }

func (a *hostApproval) listen(c deviceidentity.OwnerChallenge, approved chan struct{}) {
	cmd, err := a.h.prompt(a.ctx)
	if err != nil {
		return
	}
	input, err := cmd.StdinPipe()
	if err != nil {
		return
	}
	defer input.Close()
	output, err := cmd.StdoutPipe()
	if err != nil {
		return
	}
	defer output.Close()
	if cmd.Start() != nil {
		return
	}
	defer func() { a.cancel(); _ = cmd.Wait() }()
	if json.NewEncoder(input).Encode(localConsentWindow{c, a.autoID != ""}) != nil {
		return
	}
	events := make(chan byte)
	go func() {
		defer close(events)
		reader := bufio.NewReader(output)
		for {
			ch, err := reader.ReadByte()
			if err != nil {
				return
			}
			select {
			case events <- ch:
			case <-a.ctx.Done():
				return
			}
		}
	}()
	seen, accepted := false, false
	heartbeat := time.NewTimer(5 * time.Second)
	defer heartbeat.Stop()
	tick := time.NewTicker(150 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-a.ctx.Done():
			return
		case <-heartbeat.C:
			return
		case <-tick.C:
			if !a.h.EnabledFor(a.h.e) || !a.approvalActive() || (!a.consumed.Load() && time.Now().Unix() >= a.confirmBy) {
				return
			}
		case event := <-events:
			switch event {
			case '.':
				seen = true
				heartbeat.Reset(2 * time.Second)
				if !accepted && a.autoID != "" {
					if !a.approvalActive() || time.Now().Unix() >= c.ConfirmBy {
						return
					}
					accepted = true
					close(approved)
				}
			case 'Y':
				if !seen || accepted || a.autoID != "" || time.Now().Unix() >= c.ConfirmBy {
					return
				}
				accepted = true
				close(approved)
			default:
				return
			}
		}
	}
}
func (a *hostApproval) Active() bool { return a != nil && a.ctx.Err() == nil && a.h.EnabledFor(a.h.e) }
func (a *hostApproval) Close()       { a.cancel(); <-a.done }
func (a *hostApproval) Open(parent context.Context, active func() bool) (PrivatePTY, error) {
	if parent == nil || parent.Err() != nil || active == nil || !a.Active() || !a.approvalActive() || !active() || time.Now().Unix() >= a.confirmBy || !a.consumed.CompareAndSwap(false, true) {
		return nil, errPrivatePTY
	}
	return a.h.open(parent, func() bool { return active() && a.Active() })
}
