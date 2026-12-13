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

// The private guard context can be minted only here. Unlike an owner token
// on an MCP call it carries a single browser-confirmed operation and its
// bound, signed approval. Consent is the only pre-proof operation.
type ownerShellDispatchKey struct{}
type ownerShellDispatch struct {
	request *privateOwnerRequest
	lease   *privateOwnerLease
	op      protocol.OwnerShellOp
}

func (d ownerShellDispatch) validLocked(now time.Time) bool {
	g := d.request
	if g == nil || (g.challenge.Purpose != deviceidentity.OwnerShell && g.challenge.Purpose != deviceidentity.HostShell) || !g.challenge.AllowInput || !g.confirmed.Load() {
		return false
	}
	if d.op == protocol.ShellConsent {
		return d.lease == nil && !g.claimed.Load() && now.Unix() < g.challenge.ConfirmBy && g.validLocked("", now)
	}
	l := d.lease
	return l != nil && l.request == g && l.consumed.Load() && l.lifetime.Err() == nil && g.validLocked(l.fingerprint, now)
}

func (d ownerShellDispatch) allowed(r *http.Request) bool {
	g := d.request
	if !g.browser(r) {
		return false
	}
	if d.op == protocol.ShellConsent {
		g.s.mu.Lock()
		ok := d.validLocked(time.Now())
		g.s.mu.Unlock()
		return ok
	}
	switch d.op {
	case protocol.ShellOpen, protocol.ShellRead:
		return d.lease.allows(r, ownerRead)
	case protocol.ShellWrite:
		return d.lease.allows(r, ownerWrite)
	case protocol.ShellResize:
		return d.lease.allows(r, ownerResize)
	case protocol.ShellStop:
		return d.lease.allows(r, ownerStop)
	}
	return false
}

func (g *privateOwnerRequest) callShell(r *http.Request, l *privateOwnerLease, f protocol.OwnerShellFrame) (protocol.OwnerShellReply, error) {
	denied := errors.New("private terminal authorization unavailable")
	d := ownerShellDispatch{g, l, f.Op}
	f.Scope = g.challenge
	if !f.Valid() || !d.allowed(r) {
		return protocol.OwnerShellReply{}, denied
	}
	ctx := authzctx.WithUserID(r.Context(), f.Scope.OwnerID)
	ctx = context.WithValue(ctx, usageTargetKey{}, usageTarget{route: f.Scope.Route, payer: f.Scope.OwnerID})
	ctx = context.WithValue(ctx, ownerShellDispatchKey{}, d)
	ctx = authzctx.WithChecker(ctx, func() bool { return d.allowed(r) })
	deadline := time.Now().Add(8 * time.Second)
	if f.Op == protocol.ShellConsent {
		deadline = time.Unix(f.Scope.ConfirmBy, 0)
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	if l != nil {
		stop := context.AfterFunc(l.lifetime, cancel)
		defer stop()
	}
	reply, err := g.broker.OwnerShellCall(ctx, f)
	if err != nil || ctx.Err() != nil || !d.allowed(r) {
		return protocol.OwnerShellReply{}, denied
	}
	return reply, nil
}

// Open and consume once. Never send an approval proof, cookie, credential
// hash, or grant object to browser code.
func (g *privateOwnerRequest) startShell(parent context.Context, r *http.Request) *privateOwnerLease {
	if !g.confirmed.Load() || !g.browser(r) {
		return nil
	}
	reply, err := g.callShell(r, nil, protocol.OwnerShellFrame{Op: protocol.ShellConsent})
	if err != nil || reply.Proof == nil {
		return nil
	}
	lease := g.confirmDevice(parent, *reply.Proof)
	if lease == nil {
		return nil
	}
	capability, ok := lease.shell(r)
	if !ok || !capability.AllowWrite || !capability.OwnerActive() {
		lease.cancel()
		return nil
	}
	if _, err := g.callShell(r, lease, protocol.OwnerShellFrame{Op: protocol.ShellOpen}); err != nil {
		lease.cancel()
		return nil
	}
	return lease
}
