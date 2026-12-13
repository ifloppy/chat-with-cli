//go:build linux && !android

package engine

import (
	"bufio"
	"context"
	"crypto/ed25519"
	_ "embed"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"github.com/ifloppy/chat-with-cli/internal/ownerdesktop"
)

// PrivateDesktopBinding comes from an explicitly enrolled device on a trusted
// private connection. Never derive these values from browser request fields
// or the challenge itself. Cancel the parent on replacement or local opt-out.
type PrivateDesktopBinding struct {
	Host                          bool // distinct pinned, managed Agent authority; never inferred from the challenge
	Enabled                       bool
	Origin, OwnerID, ConnectionID string
	Active                        func() bool
	AutoApprove                   func() string // Host only, read from device-local policy.
}

// LocalAuto is a display mode only. It never arrives via the challenge and
// is never signed as a substitute for the device's per-request decision.
type localConsentWindow struct {
	deviceidentity.OwnerChallenge
	LocalAuto bool
}

// The signed reply never contains the Agent token or private key. A process
// must give the handle back to Open, or Close it on denial or disconnection.
type PrivateDesktopConsent struct {
	engine    *Engine
	binding   PrivateDesktopBinding
	challenge deviceidentity.OwnerChallenge
	key       ed25519.PublicKey
	proof     deviceidentity.OwnerProof
	proofSent bool
	autoID    string
	ctx       context.Context
	cancel    context.CancelFunc
	done      chan struct{}
	pipe      io.WriteCloser
	mu        sync.Mutex
	opening   chan struct{}
	deadline  *time.Timer
}

//go:embed desktop_consent.py
var consentWindow string

type desktopPrompt func(context.Context) (*exec.Cmd, error)

func waylandConsentWindow(ctx context.Context) (*exec.Cmd, error) {
	return waylandPrompt(ctx, consentWindow+"\napp, window = create_window()\nsys.exit(app.exec())\n")
}

func waylandPrompt(ctx context.Context, script string) (*exec.Cmd, error) {
	dir, socket := os.Getenv("XDG_RUNTIME_DIR"), os.Getenv("WAYLAND_DISPLAY")
	if !filepath.IsAbs(dir) || socket == "" || socket == "." || socket == ".." || filepath.Base(socket) != socket {
		return nil, errCurrentDesktop
	}
	for path, kind := range map[string]os.FileMode{dir: os.ModeDir, filepath.Join(dir, socket): os.ModeSocket} {
		info, err := os.Lstat(path)
		if err != nil || info.Mode().Type() != kind || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) || kind == os.ModeDir && info.Mode().Perm()&0077 != 0 {
			return nil, errCurrentDesktop
		}
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-B", "-u", "-c", script)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/bin", "LANG=C.UTF-8", "HOME=/nonexistent", "QT_QPA_PLATFORM=wayland", "XDG_SESSION_TYPE=wayland",
		"XDG_RUNTIME_DIR=" + dir, "WAYLAND_DISPLAY=" + socket}
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	return cmd, nil
}

func (e *Engine) RequestPrivateDesktop(parent context.Context, binding PrivateDesktopBinding, challenge deviceidentity.OwnerChallenge,
	identity *deviceidentity.Identity, token string) (*PrivateDesktopConsent, error) {
	return e.requestPrivateDesktop(parent, binding, challenge, identity, token, waylandConsentWindow)
}

func (e *Engine) requestPrivateDesktop(parent context.Context, b PrivateDesktopBinding, c deviceidentity.OwnerChallenge,
	id *deviceidentity.Identity, token string, launch desktopPrompt) (*PrivateDesktopConsent, error) {
	purpose := deviceidentity.CurrentDesktop
	if b.Host {
		purpose = deviceidentity.HostDesktop
	}
	if e == nil || parent == nil || parent.Err() != nil || !b.Enabled || b.Active == nil || !b.Active() ||
		!e.cfg.AllowComputerControl || strings.TrimSpace(e.cfg.KillSwitchPath) == "" || e.killSwitchActive() ||
		os.Getuid() == 0 || os.Getenv("XDG_SESSION_TYPE") != "wayland" || !strings.HasPrefix(os.Getenv("DBUS_SESSION_BUS_ADDRESS"), "unix:") ||
		b.OwnerID != c.OwnerID || b.ConnectionID != c.ConnectionID || b.Origin != c.Origin || c.Purpose != purpose ||
		token == "" || id == nil || !c.CanApprove(id.PublicKey()) {
		return nil, errCurrentDesktop
	}
	for _, field := range []string{c.Origin, c.OwnerID, c.BrowserID, c.GrantID, c.ConnectionID} {
		if len(field) > 160 || strings.IndexFunc(field, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
			return nil, errCurrentDesktop
		}
	}
	owner, release := e.WorkbenchContext(parent)
	ctx, cancel := context.WithDeadline(owner, time.Unix(c.ExpiresAt, 0))
	d := &PrivateDesktopConsent{engine: e, binding: b, challenge: c, key: id.PublicKey(), ctx: ctx, cancel: cancel, done: make(chan struct{})}
	if b.Host && b.AutoApprove != nil {
		d.autoID = b.AutoApprove()
	}
	e.privateDesktopMu.Lock()
	if ctx.Err() != nil || e.privateDesktopClosed || e.privateDesktopDone != nil {
		e.privateDesktopMu.Unlock()
		cancel()
		release()
		return nil, errCurrentDesktop
	}
	e.privateDesktopCancel, e.privateDesktopDone = cancel, d.done
	e.privateDesktopMu.Unlock()
	d.deadline = time.AfterFunc(time.Until(time.Unix(c.ConfirmBy, 0)), cancel)
	approved := make(chan struct{})
	go d.run(launch, approved, release)
	select {
	case <-ctx.Done():
		return nil, errCurrentDesktop
	case <-approved:
	}
	if ctx.Err() != nil || !d.approvalActive() {
		cancel()
		return nil, errCurrentDesktop
	}
	// Only this branch is allowed to sign. No credentials enter Qt.
	proof, err := id.ApproveOwnerChallenge(c, deviceidentity.OwnerDecision{Approved: true, Shown: c, Origin: b.Origin,
		Purpose: purpose, AllowInput: true}, token)
	if err != nil || ctx.Err() != nil || !c.Verify(d.key, proof) {
		cancel()
		return nil, errCurrentDesktop
	}
	d.proof = proof
	return d, nil
}

// Changing back to Ask (or issuing a different generation) revokes an
// automatic grant. A pending manual prompt never upgrades in place.
func (d *PrivateDesktopConsent) approvalActive() bool {
	return d.binding.Active() && (d.autoID == "" || d.binding.AutoApprove() == d.autoID)
}

func (d *PrivateDesktopConsent) run(launch desktopPrompt, approved chan struct{}, release context.CancelFunc) {
	defer func() {
		d.cancel()
		d.deadline.Stop()
		d.mu.Lock()
		pending := d.opening
		d.mu.Unlock()
		if pending != nil {
			<-pending
		}
		release()
		d.engine.privateDesktopMu.Lock()
		d.engine.privateDesktopCancel, d.engine.privateDesktopDone = nil, nil
		close(d.done)
		d.engine.privateDesktopMu.Unlock()
	}()
	cmd, err := launch(d.ctx)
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
	defer func() { d.cancel(); _ = cmd.Wait() }()
	d.pipe = input
	if json.NewEncoder(input).Encode(localConsentWindow{d.challenge, d.autoID != ""}) != nil {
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
			case <-d.ctx.Done():
				return
			}
		}
	}()
	seen, accepted := false, false
	heartbeat := time.NewTimer(5 * time.Second)
	defer heartbeat.Stop()
	checks := time.NewTicker(250 * time.Millisecond)
	defer checks.Stop()
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-heartbeat.C:
			return
		case <-checks.C:
			if !d.approvalActive() {
				return
			}
		case event := <-events:
			switch event {
			case '.':
				seen = true
				heartbeat.Reset(2 * time.Second)
				// Even a preauthorized device needs a visible, revocable
				// stop control. This does not select a Portal screen.
				if !accepted && d.autoID != "" {
					if !d.approvalActive() || time.Now().Unix() >= d.challenge.ConfirmBy {
						return
					}
					accepted = true
					close(approved)
				}
			case 'Y':
				if !seen || accepted || d.autoID != "" {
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

// Proof releases the signed decision once, to the enrolled Agent transport.
func (d *PrivateDesktopConsent) Proof() (deviceidentity.OwnerProof, bool) {
	if d == nil || d.ctx == nil {
		return deviceidentity.OwnerProof{}, false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.proofSent || d.ctx.Err() != nil || !d.approvalActive() || !d.challenge.Verify(d.key, d.proof) {
		return deviceidentity.OwnerProof{}, false
	}
	d.proofSent = true
	return d.proof, true
}

// Open still requires the Relay's one-use authorization. It creates a fresh
// non-persistent chooser session only after both confirmations. The window
// remains alive through selection and control; losing it cancels both.
func (d *PrivateDesktopConsent) Open(request context.Context, resource ownerdesktop.Resource, lease ownerdesktop.Lease) (*ownerdesktop.Controller, error) {
	if d == nil {
		return nil, errCurrentDesktop
	}
	d.mu.Lock()
	if !d.proofSent || d.opening != nil || d.ctx.Err() != nil {
		d.mu.Unlock()
		return nil, errCurrentDesktop
	}
	pending := make(chan struct{})
	d.opening = pending
	d.mu.Unlock()
	started := false
	defer func() {
		if !started {
			d.cancel()
			close(pending)
		}
	}()
	c := d.challenge
	scope := ownerdesktop.Scope{UserID: c.OwnerID, Route: c.Route, ConnectionID: c.ConnectionID, BrowserID: c.BrowserID, GrantID: c.GrantID}
	if !d.deadline.Stop() || !d.approvalActive() || lease.Lifetime == nil || lease.Allowed == nil || lease.Scope != scope ||
		!lease.ExpiresAt.Equal(time.Unix(c.ExpiresAt, 0)) || !resource.VerifiedKey.Equal(d.key) ||
		!c.Verify(d.key, d.proof) {
		return nil, errCurrentDesktop
	}
	// Cancel immediately from either side. Isolate the source even if the
	// HTTP request that opened the session subsequently completes.
	life, cancel := context.WithCancel(lease.Lifetime)
	stop := context.AfterFunc(d.ctx, cancel)
	lease.Lifetime = life
	allowed := lease.Allowed
	lease.Allowed = func(s ownerdesktop.Scope) bool {
		return d.ctx.Err() == nil && d.approvalActive() && allowed(s)
	}
	source := &currentDesktopSource{enabled: true, engine: d.engine}
	ctl, err := ownerdesktop.Open(request, resource, lease, source.openDevice)
	if err != nil {
		stop()
		cancel()
		return nil, errCurrentDesktop
	}
	started = true
	go func() {
		<-ctl.Done()
		stop()
		cancel()
		d.cancel()
		close(pending)
	}()
	if _, err := io.WriteString(d.pipe, "sharing\n"); err != nil || d.ctx.Err() != nil {
		d.cancel()
		return nil, errCurrentDesktop
	}
	return ctl, nil
}

func (d *PrivateDesktopConsent) Done() <-chan struct{} { return d.done }

func (d *PrivateDesktopConsent) Close() {
	if d == nil || d.cancel == nil {
		return
	}
	d.cancel()
	select {
	case <-d.done:
	case <-time.After(3 * time.Second):
	}
}
