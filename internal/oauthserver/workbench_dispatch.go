package oauthserver

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/authzctx"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
)

type workbenchDispatchKey struct{}
type workbenchDispatch struct {
	access *workbenchAccess
	permit workbenchPermit
}

func (p workbenchPermit) method() protocol.WorkbenchMethod {
	switch p.feature {
	case workbenchTerminal:
		return protocol.WorkbenchTerminal
	case workbenchDesktop:
		return protocol.WorkbenchDesktop
	}
	return ""
}

// Only server-internal dispatch can create this context. Ordinary MCP tokens,
// including the device owner's, never authorize a workbench method.
func (s *Server) brokerCallAllowedLocked(ctx context.Context, userID, route, method string, now time.Time) bool {
	if protocol.BrowserDeviceFeature(method) != "" {
		p, ok := ctx.Value(browserDevicePermitKey{}).(browserDevicePermit)
		return ok && p.server == s && p.owner == userID && p.route == route && p.method == method &&
			s.browserDeviceOwnerLocked(p.handle, route, now) == userID
	}
	if method == protocol.OwnerDesktopMethod || method == protocol.HostDesktopMethod {
		d, ok := ctx.Value(ownerDesktopKey{}).(ownerDesktopCall)
		return ok && d.g != nil && d.g.s == s && d.g.challenge.Purpose == method && d.g.challenge.Route == route &&
			d.g.challenge.OwnerID == userID && d.validLocked(now)
	}
	if method == protocol.OwnerShellMethod || method == protocol.HostShellMethod {
		d, ok := ctx.Value(ownerShellDispatchKey{}).(ownerShellDispatch)
		return ok && d.request != nil && d.request.s == s && d.request.challenge.Purpose == method && d.request.challenge.Route == route &&
			d.request.challenge.OwnerID == userID && d.validLocked(now)
	}
	d, workbench := ctx.Value(workbenchDispatchKey{}).(workbenchDispatch)
	if !workbench {
		return !protocol.WorkbenchMethod(method).Valid() && s.deviceToolAllowedLocked(userID, route, method, now)
	}
	g := d.permit.grant
	return d.access != nil && d.access.server == s && d.permit.method().Valid() && string(d.permit.method()) == method &&
		g.route == route && g.recipient == userID && g.acceptedBy != "" && g.allows(d.permit.feature) &&
		d.access.grants[deviceShareKey(route, userID)] == g && d.access.liveLocked(g, now)
}

// The browser cannot choose an Agent method, billing target, or identity.
func (p *workbenchPilot) dispatchWorkbench(ctx context.Context, permit workbenchPermit, request json.RawMessage) (json.RawMessage, error) {
	denied := errors.New("workbench operation unavailable")
	if p.broker == nil || !permit.method().Valid() || p.available&permit.feature == 0 ||
		len(request) == 0 || request[0] != '{' || len(request) > protocol.MaxWorkbenchFrame ||
		!json.Valid(request) || !p.access.stillAllowed(permit) {
		return nil, denied
	}
	g := permit.grant
	raw, err := json.Marshal(protocol.WorkbenchMessage{
		Scope: protocol.WorkbenchScope{
			BrowserID: tokenKey(g.id + ":" + g.acceptedBy), UserID: g.recipient, GrantID: g.id,
			Route: g.route, ExpiresAt: g.expires,
		},
		Body: request,
	})
	if err != nil {
		return nil, denied
	}
	ctx = authzctx.WithUserID(ctx, g.recipient)
	ctx = context.WithValue(ctx, usageTargetKey{}, usageTarget{route: g.route, payer: g.owner})
	ctx = context.WithValue(ctx, workbenchDispatchKey{}, workbenchDispatch{p.access, permit})
	ctx = authzctx.WithChecker(ctx, func() bool { return p.access.stillAllowed(permit) })
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	reply, err := p.broker.WorkbenchCall(ctx, g.route, permit.connectionID, permit.method(), raw)
	if err != nil || len(reply) > protocol.MaxWorkbenchFrame || !json.Valid(reply) || !p.access.stillAllowed(permit) {
		return nil, denied
	}
	return reply, nil
}
