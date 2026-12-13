//go:build linux && !android

package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"github.com/ifloppy/chat-with-cli/internal/engine"
	"github.com/ifloppy/chat-with-cli/internal/ownerdesktop"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
)

type hostDisplaySocket struct {
	client            *Client
	parent            context.Context
	other             *ownerSocket
	connection, token string
	mu                sync.Mutex
	current           *hostDisplay
	canceled          protocol.DesktopCancellations
}

type hostDisplay struct {
	ctx        context.Context
	cancel     context.CancelFunc
	challenge  deviceidentity.OwnerChallenge
	scope      ownerdesktop.Scope
	approval   *engine.PrivateDesktopConsent
	opening    bool
	controller *ownerdesktop.Controller
}

// Unlike the private one-shot socket, this does not stop or replace a managed
// Agent. No host method is advertised without an authenticated link binding.
func (c *Client) hostDesktopLink(ctx context.Context, token string, owner *ownerSocket) context.Context {
	connection, _ := ctx.Value(desktopLinkKey{}).(string)
	pin := c.HostDesktop
	if pin == nil || connection == "" || token == "" || c.TokenProvider == nil || c.Token != "" || c.AuthorizeRequest != nil ||
		c.Identity == nil || c.Identity.ID() != c.DeviceID || c.Engine == nil || c.PrivateDesktop != nil || c.PrivateTerminal != nil ||
		pin.OwnerID == "" || strings.TrimSpace(pin.OwnerID) != pin.OwnerID || strings.TrimSuffix(c.URL, "/") != pin.Origin {
		return ctx
	}
	u, err := url.Parse(pin.Origin)
	cfg := c.Engine.Config()
	if err != nil || u.Hostname() == "" || u.Scheme != "https" || pin.Origin != "https://"+u.Host ||
		!cfg.AllowScreen || !cfg.AllowComputerControl || strings.TrimSpace(cfg.KillSwitchPath) == "" {
		return ctx
	}
	return context.WithValue(ctx, desktopAuthorityKey{}, &hostDisplaySocket{client: c, parent: ctx, other: owner, connection: connection, token: token})
}

func (s *hostDisplaySocket) abort(grant string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.canceled.Stop(grant, time.Now().Unix())
	if d := s.current; d != nil && d.challenge.GrantID == grant {
		d.cancel()
	}
}

func (s *hostDisplaySocket) begin(ch deviceidentity.OwnerChallenge) *hostDisplay {
	c := s.client
	if !ch.CanApprove(c.Identity.PublicKey()) || !c.HostDesktop.gate.TryLock() {
		return nil
	}
	if s.other != nil {
		s.other.mu.Lock()
		busy := s.other.deciding || s.other.active != nil || time.Now().Unix() < s.other.pending.ConfirmBy
		s.other.mu.Unlock()
		if busy {
			c.HostDesktop.gate.Unlock()
			return nil
		}
	}
	if !c.Engine.HostDesktopIdle() {
		c.HostDesktop.gate.Unlock()
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current != nil || s.parent.Err() != nil || s.canceled.Blocks(ch, time.Now().Unix()) {
		c.HostDesktop.gate.Unlock()
		return nil
	}
	ctx, cancel := context.WithDeadline(s.parent, time.Unix(ch.ExpiresAt, 0))
	d := &hostDisplay{ctx: ctx, cancel: cancel, challenge: ch, scope: ownerdesktop.Scope{
		UserID: ch.OwnerID, Route: ch.Route, ConnectionID: ch.ConnectionID, BrowserID: ch.BrowserID, GrantID: ch.GrantID}}
	s.current = d
	return d
}
func (s *hostDisplaySocket) release(d *hostDisplay, local *engine.PrivateDesktopConsent) {
	if local != nil {
		select {
		case <-d.ctx.Done():
		case <-local.Done():
		}
		d.cancel()
		local.Close()
		<-local.Done()
	}
	s.client.Engine.WaitForDesktopCleanup()
	s.mu.Lock()
	if s.current == d {
		s.current = nil
	}
	s.mu.Unlock()
	s.client.HostDesktop.gate.Unlock()
}

func (s *hostDisplaySocket) approve(ch deviceidentity.OwnerChallenge) *deviceidentity.OwnerProof {
	d := s.begin(ch)
	if d == nil {
		return nil
	}
	c := s.client
	binding := engine.PrivateDesktopBinding{Enabled: true, Host: true, AutoApprove: c.HostDesktop.AutoApprove, Origin: c.HostDesktop.Origin, OwnerID: c.HostDesktop.OwnerID, ConnectionID: s.connection, Active: func() bool { return d.ctx.Err() == nil }}
	local, err := c.Engine.RequestPrivateDesktop(d.ctx, binding, ch, c.Identity, s.token)
	if err != nil {
		d.cancel()
		go s.release(d, nil)
		return nil
	}
	go s.release(d, local)
	proof, ok := local.Proof()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !ok || s.current != d || d.ctx.Err() != nil {
		d.cancel()
		return nil
	}
	d.approval = local
	return &proof
}

func (s *hostDisplaySocket) open(d *hostDisplay, local *engine.PrivateDesktopConsent) bool {
	ch := d.challenge
	resource := ownerdesktop.Resource{Enabled: true, OwnerID: ch.OwnerID, Route: ch.Route, ConnectionID: s.connection, VerifiedKey: s.client.Identity.PublicKey()}
	var consumed atomic.Bool
	lease := ownerdesktop.Lease{Scope: d.scope, Lifetime: d.ctx, ExpiresAt: time.Unix(ch.ExpiresAt, 0),
		Allowed: func(scope ownerdesktop.Scope) bool { return scope == d.scope && d.ctx.Err() == nil },
		Consume: func(scope ownerdesktop.Scope) bool { return scope == d.scope && consumed.CompareAndSwap(false, true) }}
	controller, err := local.Open(d.ctx, resource, lease)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil || s.current != d || d.ctx.Err() != nil {
		d.cancel()
		return false
	}
	d.controller = controller
	return true
}

func (s *hostDisplaySocket) dispatch(req protocol.Request) protocol.Response {
	denied := protocol.Response{ID: req.ID, Error: "owner desktop unavailable"}
	if s.parent.Err() != nil || req.Method != protocol.HostDesktopMethod || len(req.Args) > protocol.MaxDesktopRequest {
		return denied
	}
	var f protocol.DesktopFrame
	dec := json.NewDecoder(bytes.NewReader(req.Args))
	dec.DisallowUnknownFields()
	if dec.Decode(&f) != nil || dec.Decode(new(any)) != io.EOF || !f.Valid() {
		return denied
	}
	ch := f.Scope
	pin := s.client.HostDesktop
	if ch.Purpose != protocol.HostDesktopMethod || ch.ConnectionID != s.connection || ch.OwnerID != pin.OwnerID ||
		ch.Origin != pin.Origin || ch.Route != "id/"+s.client.DeviceID {
		return denied
	}
	var reply protocol.DesktopReply
	if f.Op == protocol.DesktopConsent {
		reply.Proof = s.approve(ch)
		if reply.Proof == nil {
			return denied
		}
	} else {
		s.mu.Lock()
		d := s.current
		if d == nil || d.challenge != ch || d.ctx.Err() != nil {
			s.mu.Unlock()
			return denied
		}
		local, controller := d.approval, d.controller
		if f.Op == protocol.DesktopOpen {
			if local == nil || d.opening {
				s.mu.Unlock()
				return denied
			}
			d.opening = true
		}
		s.mu.Unlock()
		var err error
		switch f.Op {
		case protocol.DesktopOpen:
			if !s.open(d, local) {
				return denied
			}
		case protocol.DesktopView:
			if controller == nil {
				return denied
			}
			reply.JPEG, reply.Receipt, err = controller.Frame(d.ctx, d.scope)
		case protocol.DesktopInput:
			if controller == nil {
				return denied
			}
			err = controller.Input(d.ctx, d.scope, f.Receipt, ownerdesktop.Input{Op: f.Event, Key: f.Key, X: f.X, Y: f.Y, X2: f.X2, Y2: f.Y2})
		case protocol.DesktopStop:
			d.cancel()
			return protocol.Response{ID: req.ID, Result: json.RawMessage("{}")}
		default:
			return denied
		}
		if err != nil || d.ctx.Err() != nil {
			d.cancel()
			return denied
		}
	}
	raw, err := json.Marshal(reply)
	if err != nil || len(raw) > 2<<20 {
		return denied
	}
	return protocol.Response{ID: req.ID, Result: raw}
}
