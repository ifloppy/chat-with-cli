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

type ownerSocketKey struct{}
type ownerSocket struct {
	config   PrivateTerminalConfig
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
	cancel           context.CancelFunc
}

func (c *Client) ownerShellSocket(token string) *ownerSocket {
	if c.PrivateTerminal == nil || c.Engine == nil || c.Identity == nil || c.Identity.ID() != c.DeviceID ||
		c.TokenProvider == nil || c.Token != "" || token == "" || c.AuthorizeRequest != nil || runtime.GOOS != "linux" {
		return nil
	}
	cfg := *c.PrivateTerminal
	u, err := url.Parse(c.URL)
	profile := c.Engine.Config()
	path, pathErr := c.Engine.ResolvePath(cfg.Root)
	if err != nil || u.Scheme != "https" || u.Host == "" || strings.TrimSuffix(c.URL, "/") != "https://"+u.Host ||
		cfg.OwnerID == "" || cfg.Confirm == nil || !filepath.IsAbs(cfg.Root) || pathErr != nil || path != cfg.Root ||
		!profile.AllowExec || profile.ExecSandbox != "landlock" || len(profile.RedactLineTerms) != 0 ||
		cfg.AllowProjectWrite && !profile.AllowFileWrite {
		return nil
	}
	origin := "https://" + u.Host
	return &ownerSocket{config: cfg, origin: origin, sign: func(ch deviceidentity.OwnerChallenge) (deviceidentity.OwnerProof, error) {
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
	if ch.Route != "id/"+c.DeviceID || ch.Origin != socket.origin || ch.OwnerID != socket.config.OwnerID ||
		ch.ProjectWrite != socket.config.AllowProjectWrite {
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

func (s *ownerSocket) consent(parent context.Context, e *engine.Engine, ch deviceidentity.OwnerChallenge) (deviceidentity.OwnerProof, bool) {
	s.mu.Lock()
	if s.deciding || s.active != nil || s.pending.ConfirmBy > time.Now().Unix() {
		s.mu.Unlock()
		return deviceidentity.OwnerProof{}, false
	}
	s.deciding = true
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.deciding = false; s.mu.Unlock() }()
	kill, stop := e.WorkbenchContext(parent)
	defer stop()
	ctx, cancel := context.WithDeadline(kill, time.Unix(ch.ConfirmBy, 0))
	defer cancel()
	if ctx.Err() != nil || !s.config.Confirm(ctx, ch) || ctx.Err() != nil {
		return deviceidentity.OwnerProof{}, false
	}
	proof, err := s.sign(ch)
	if err != nil {
		return deviceidentity.OwnerProof{}, false
	}
	s.mu.Lock()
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
	s.pending = deviceidentity.OwnerChallenge{}
	s.deciding = true
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.deciding = false; s.mu.Unlock() }()
	ctx, cancel := context.WithDeadline(parent, time.Unix(ch.ExpiresAt, 0))
	a := &ownerStream{scope: ch, output: make(chan []byte, 2), started: time.Now(), cancel: cancel}
	p, err := e.OpenPrivatePTY(ctx, engine.PrivatePTYSource{Enabled: true, Root: s.config.Root,
		AllowWrite: ch.ProjectWrite, OwnerActive: func() bool { return ctx.Err() == nil && a.live() }})
	if err != nil || ctx.Err() != nil || !a.live() {
		cancel()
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
	return time.Since(a.started)-time.Duration(a.last.Load()) < 4*time.Second && time.Now().Unix() < a.scope.ExpiresAt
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
