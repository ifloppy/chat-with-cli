package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/url"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"github.com/ifloppy/chat-with-cli/internal/engine"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
)

// PrivateTerminalConfig is local policy, not wire data. Confirm must present
// the exact request on this device and return only a fresh local decision.
type PrivateTerminalConfig struct {
	OwnerID, Root     string
	AllowProjectWrite bool
	Confirm           func(context.Context, deviceidentity.OwnerChallenge) bool
}

// HostTerminalConfig cannot be received over the wire. The local Linux
// provider owns the account selection, consent window and process lifetime.
type HostTerminalConfig struct {
	OwnerID  string
	Provider engine.HostTerminal
}

type ownerSocketKey struct{}
type ownerSocket struct {
	config       PrivateTerminalConfig
	purpose      string
	host         engine.HostTerminal
	approval     engine.HostApproval
	connection   string
	hostGrant    string
	hostLifetime context.Context
	stopHost     context.CancelFunc
	// Separate per-socket tombstones; no shared state with desktop grants.
	canceled protocol.DesktopCancellations
	origin   string
	sign     func(deviceidentity.OwnerChallenge) (deviceidentity.OwnerProof, error)
	mu       sync.Mutex
	deciding bool
	pending  deviceidentity.OwnerChallenge
	active   *ownerStream
}

type ownerStream struct {
	scope deviceidentity.OwnerChallenge
	engine.PrivatePTY
	output           chan []byte
	started          time.Time
	last             atomic.Int64
	reading, writing atomic.Bool
	hostActive       func() bool
	cancel           context.CancelFunc
}

func (c *Client) ownerShellSocket(token string) *ownerSocket {
	if (c.PrivateTerminal == nil) == (c.HostTerminal == nil) || c.Engine == nil || c.Identity == nil || c.Identity.ID() != c.DeviceID ||
		c.TokenProvider == nil || c.Token != "" || token == "" || c.AuthorizeRequest != nil || runtime.GOOS != "linux" {
		return nil
	}
	u, err := url.Parse(c.URL)
	if c.HostTerminal != nil {
		h := c.HostTerminal
		if err != nil || u.Scheme != "https" || u.Host == "" || strings.TrimSuffix(c.URL, "/") != "https://"+u.Host ||
			c.PrivateDesktop != nil || h.OwnerID == "" || h.Provider == nil || !h.Provider.EnabledFor(c.Engine) {
			return nil
		}
		origin := "https://" + u.Host
		return &ownerSocket{config: PrivateTerminalConfig{OwnerID: h.OwnerID}, origin: origin, purpose: deviceidentity.HostShell, host: h.Provider, sign: func(ch deviceidentity.OwnerChallenge) (deviceidentity.OwnerProof, error) {
			return c.Identity.ApproveOwnerChallenge(ch, deviceidentity.OwnerDecision{Approved: true, Shown: ch, Origin: origin, Purpose: deviceidentity.HostShell, AllowInput: true}, token)
		}}
	}
	cfg := *c.PrivateTerminal
	profile := c.Engine.Config()
	path, pathErr := c.Engine.ResolvePath(cfg.Root)
	if err != nil || u.Scheme != "https" || u.Host == "" || strings.TrimSuffix(c.URL, "/") != "https://"+u.Host ||
		cfg.OwnerID == "" || cfg.Confirm == nil || !filepath.IsAbs(cfg.Root) || pathErr != nil || path != cfg.Root ||
		!profile.AllowExec || profile.ExecSandbox != "landlock" || len(profile.RedactLineTerms) != 0 ||
		cfg.AllowProjectWrite && !profile.AllowFileWrite {
		return nil
	}
	origin := "https://" + u.Host
	return &ownerSocket{config: cfg, origin: origin, purpose: deviceidentity.OwnerShell, sign: func(ch deviceidentity.OwnerChallenge) (deviceidentity.OwnerProof, error) {
		return c.Identity.ApproveOwnerChallenge(ch, deviceidentity.OwnerDecision{Approved: true, Shown: ch,
			Origin: origin, Purpose: deviceidentity.OwnerShell, AllowInput: true}, token)
	}}
}

// Never pass terminal bytes through Engine.Invoke, detached task logs or
// MCP observers. A fresh private state object belongs to each signed socket.
func (c *Client) handleOwnerShell(ctx context.Context, req protocol.Request) protocol.Response {
	denied := protocol.Response{ID: req.ID, Error: "private terminal unavailable"}
	socket, _ := ctx.Value(ownerSocketKey{}).(*ownerSocket)
	if socket == nil || ctx.Err() != nil || len(req.Args) > protocol.MaxOwnerShellFrame {
		return denied
	}
	var frame protocol.OwnerShellFrame
	decoder := json.NewDecoder(bytes.NewReader(req.Args))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&frame) != nil || decoder.Decode(new(any)) != io.EOF || !frame.Valid() {
		return denied
	}
	ch := frame.Scope
	if ch.Purpose != socket.purpose || req.Method != socket.purpose || ch.Route != "id/"+c.DeviceID || ch.Origin != socket.origin || ch.OwnerID != socket.config.OwnerID ||
		ch.ProjectWrite != socket.config.AllowProjectWrite || socket.host != nil && (socket.connection == "" || socket.connection != ch.ConnectionID) {
		return denied
	}
	var reply protocol.OwnerShellReply
	switch frame.Op {
	case protocol.ShellConsent:
		if !ch.CanApprove(c.Identity.PublicKey()) {
			return denied
		}
		proof, ok := socket.consent(ctx, c.Engine, ch)
		if !ok {
			return denied
		}
		reply.Proof = &proof
	case protocol.ShellOpen:
		if !socket.open(ctx, c.Engine, ch) {
			return denied
		}
	default:
		socket.mu.Lock()
		stream := socket.active
		socket.mu.Unlock()
		if stream == nil || stream.scope != ch || !stream.live() {
			return denied
		}
		if !stream.operate(ctx, frame, &reply) {
			return denied
		}
	}
	raw, err := json.Marshal(reply)
	if err != nil || ctx.Err() != nil {
		return denied
	}
	return protocol.Response{ID: req.ID, Result: raw}
}

// The socket reader must remain non-blocking. The grant's context covers
// the prompt, the approval-to-open handoff, and the whole live PTY.
func (s *ownerSocket) abortHost(grant string) {
	if s.host == nil || grant == "" || len(grant) > 128 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.canceled.Stop(grant, time.Now().Unix())
	if s.hostGrant != grant {
		return
	}
	if s.stopHost != nil {
		s.stopHost()
	}
	if s.pending.GrantID == grant {
		s.pending = deviceidentity.OwnerChallenge{}
		s.approval = nil
	}
}

func (s *ownerSocket) consent(parent context.Context, e *engine.Engine, ch deviceidentity.OwnerChallenge) (deviceidentity.OwnerProof, bool) {
	s.mu.Lock()
	if s.deciding || s.active != nil || s.pending.ConfirmBy > time.Now().Unix() || s.host != nil && s.canceled.Blocks(ch, time.Now().Unix()) {
		s.mu.Unlock()
		return deviceidentity.OwnerProof{}, false
	}
	s.deciding = true
	if s.host != nil {
		if s.stopHost != nil {
			s.stopHost()
		}
		s.hostLifetime, s.stopHost = context.WithDeadline(parent, time.Unix(ch.ExpiresAt, 0))
		s.hostGrant = ch.GrantID
		parent = s.hostLifetime
	}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.deciding = false
		if s.host != nil && s.pending != ch {
			s.stopHost()
		}
		s.mu.Unlock()
	}()
	kill, stop := e.WorkbenchContext(parent)
	defer stop()
	ctx, cancel := context.WithDeadline(kill, time.Unix(ch.ConfirmBy, 0))
	defer cancel()
	var approval engine.HostApproval
	if s.host != nil {
		var err error
		approval, err = s.host.Request(parent, ch)
		if err != nil || approval == nil || ctx.Err() != nil || !approval.Active() {
			if approval != nil {
				approval.Close()
			}
			return deviceidentity.OwnerProof{}, false
		}
	} else if ctx.Err() != nil || !s.config.Confirm(ctx, ch) || ctx.Err() != nil {
		return deviceidentity.OwnerProof{}, false
	}
	proof, err := s.sign(ch)
	if err != nil || ctx.Err() != nil {
		if approval != nil {
			approval.Close()
		}
		return deviceidentity.OwnerProof{}, false
	}
	s.mu.Lock()
	if s.host != nil && (parent.Err() != nil || s.canceled.Blocks(ch, time.Now().Unix())) {
		s.mu.Unlock()
		approval.Close()
		return deviceidentity.OwnerProof{}, false
	}
	s.approval = approval
	s.pending = ch
	s.mu.Unlock()
	return proof, true
}

func (s *ownerSocket) open(parent context.Context, e *engine.Engine, ch deviceidentity.OwnerChallenge) bool {
	s.mu.Lock()
	if s.deciding || s.active != nil || s.pending != ch {
		s.mu.Unlock()
		return false
	}
	if s.host != nil {
		if s.hostGrant != ch.GrantID || s.hostLifetime == nil || s.hostLifetime.Err() != nil || s.canceled.Blocks(ch, time.Now().Unix()) {
			s.mu.Unlock()
			return false
		}
		parent = s.hostLifetime
	}
	approval := s.approval
	s.approval = nil
	s.pending = deviceidentity.OwnerChallenge{}
	s.deciding = true
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.deciding = false; s.mu.Unlock() }()
	ctx, cancel := context.WithDeadline(parent, time.Unix(ch.ExpiresAt, 0))
	a := &ownerStream{scope: ch, output: make(chan []byte, 2), started: time.Now(), cancel: cancel}
	var p engine.PrivatePTY
	var err error
	active := func() bool { return ctx.Err() == nil && a.live() }
	if s.host != nil {
		if approval == nil || !approval.Active() {
			cancel()
			if approval != nil {
				approval.Close()
			}
			return false
		}
		a.hostActive = approval.Active
		p, err = approval.Open(ctx, active)
	} else {
		p, err = e.OpenPrivatePTY(ctx, engine.PrivatePTYSource{Enabled: true, Root: s.config.Root, AllowWrite: ch.ProjectWrite, OwnerActive: active})
	}
	if err != nil || p == nil || ctx.Err() != nil || !a.live() {
		cancel()
		if approval != nil {
			approval.Close()
		}
		if p != nil {
			_ = p.Close()
		}
		return false
	}
	a.PrivatePTY = p
	s.mu.Lock()
	s.active = a
	s.mu.Unlock()
	go func() {
		<-p.Done()
		cancel()
		if approval != nil {
			approval.Close()
		}
		s.mu.Lock()
		if s.active == a {
			s.active = nil
		}
		s.mu.Unlock()
	}()
	go func() {
		for {
			buf := make([]byte, 8192)
			n, err := p.Read(buf)
			if n > 0 {
				select {
				case a.output <- buf[:n]:
				case <-p.Done():
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	return true
}

func (a *ownerStream) live() bool {
	return time.Since(a.started)-time.Duration(a.last.Load()) < 4*time.Second && time.Now().Unix() < a.scope.ExpiresAt && (a.hostActive == nil || a.hostActive())
}

func (a *ownerStream) operate(ctx context.Context, f protocol.OwnerShellFrame, out *protocol.OwnerShellReply) bool {
	select {
	case <-a.Done():
		return false
	default:
	}
	switch f.Op {
	case protocol.ShellRead:
		if !a.reading.CompareAndSwap(false, true) {
			return false
		}
		defer a.reading.Store(false)
		a.last.Store(int64(time.Since(a.started)))
		select {
		case out.Data = <-a.output:
		case <-time.After(225 * time.Millisecond):
		case <-a.Done():
			return false
		case <-ctx.Done():
			return false
		}
	case protocol.ShellResize, protocol.ShellWrite:
		if !a.writing.CompareAndSwap(false, true) {
			return false
		}
		defer a.writing.Store(false)
		if f.Op == protocol.ShellResize {
			if a.Resize(f.Cols, f.Rows) != nil {
				return false
			}
		} else if n, err := a.Write(f.Data); err != nil || n != len(f.Data) {
			return false
		}
	case protocol.ShellStop:
		a.cancel()
		return a.Close() == nil
	default:
		return false
	}
	select {
	case <-a.Done():
		return false
	default:
		return a.live()
	}
}
