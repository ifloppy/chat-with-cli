package oauthserver

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/authzctx"
	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
)

// No generic method dispatch and no owner-shell, workbench or MCP grants.
type ownerDesktopKey struct{}
type ownerDesktopCall struct {
	g  *privateOwnerRequest
	l  *privateOwnerLease
	op protocol.DesktopOp
}

func (d ownerDesktopCall) validLocked(now time.Time) bool {
	g := d.g
	if g == nil || (g.challenge.Purpose != deviceidentity.CurrentDesktop && g.challenge.Purpose != deviceidentity.HostDesktop) || !g.challenge.AllowInput ||
		g.challenge.ProjectWrite || !g.confirmed.Load() {
		return false
	}
	if d.op == protocol.DesktopConsent {
		return d.l == nil && !g.claimed.Load() && now.Unix() < g.challenge.ConfirmBy && g.validLocked("", now)
	}
	switch d.op {
	case protocol.DesktopOpen, protocol.DesktopView, protocol.DesktopInput, protocol.DesktopStop:
		return d.l != nil && d.l.request == g && d.l.consumed.Load() && d.l.lifetime.Err() == nil && g.validLocked(d.l.fingerprint, now)
	}
	return false
}

func (d ownerDesktopCall) allowed(r *http.Request) bool {
	g := d.g
	if !g.browser(r) || !g.broker.HasDesktopLink(g.challenge) {
		return false
	}
	if d.op == protocol.DesktopConsent {
		g.s.mu.Lock()
		ok := d.validLocked(time.Now())
		g.s.mu.Unlock()
		return ok
	}
	if d.l == nil || d.l.request != g {
		return false
	}
	switch d.op {
	case protocol.DesktopOpen, protocol.DesktopView:
		return d.l.allows(r, ownerView)
	case protocol.DesktopInput:
		return d.l.allows(r, ownerInput)
	case protocol.DesktopStop:
		return d.l.allows(r, ownerStop)
	}
	return false
}

func (g *privateOwnerRequest) callDesktop(r *http.Request, l *privateOwnerLease, f protocol.DesktopFrame) (protocol.DesktopReply, error) {
	var zero protocol.DesktopReply
	denied := errors.New("private desktop unavailable")
	f.Scope = g.challenge
	d := ownerDesktopCall{g, l, f.Op}
	if !f.Valid() || !d.allowed(r) {
		return zero, denied
	}
	ctx := authzctx.WithUserID(r.Context(), f.Scope.OwnerID)
	ctx = context.WithValue(ctx, usageTargetKey{}, usageTarget{route: f.Scope.Route, payer: f.Scope.OwnerID})
	ctx = context.WithValue(ctx, ownerDesktopKey{}, d)
	ctx = authzctx.WithChecker(ctx, func() bool { return d.allowed(r) })
	deadline := time.Now().Add(5 * time.Second)
	switch f.Op {
	case protocol.DesktopConsent:
		deadline = time.Unix(f.Scope.ConfirmBy, 0)
	case protocol.DesktopOpen:
		deadline = time.Now().Add(76 * time.Second)
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	if l != nil {
		stop := context.AfterFunc(l.lifetime, cancel)
		defer stop()
	}
	reply, err := g.broker.OwnerDesktopCall(ctx, f)
	if err != nil || ctx.Err() != nil || !d.allowed(r) {
		return zero, denied
	}
	return reply, nil
}

func (g *privateOwnerRequest) endDesktop() {
	if g.challenge.Purpose == deviceidentity.HostDesktop {
		g.broker.EndHostDesktop(g.challenge)
		return
	}
	g.broker.EndOwnerDesktop(g.challenge.Route, g.challenge.ConnectionID)
}

func (g *privateOwnerRequest) startDesktop(r *http.Request) *privateOwnerLease {
	reply, err := g.callDesktop(r, nil, protocol.DesktopFrame{Op: protocol.DesktopConsent})
	if err != nil || reply.Proof == nil {
		return nil
	}
	l := g.confirmDevice(context.Background(), *reply.Proof)
	if l == nil {
		return nil
	}
	_, grant, ok := l.desktop(r)
	if !ok || !grant.Consume(grant.Scope) {
		l.cancel()
		return nil
	}
	if _, err := g.callDesktop(r, l, protocol.DesktopFrame{Op: protocol.DesktopOpen}); err != nil {
		l.cancel()
		return nil
	}
	return l
}
