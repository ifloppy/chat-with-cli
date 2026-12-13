package relay

import (
	"context"
	"crypto/subtle"
	"slices"
	"strings"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
)

// EndHostTerminal sends only a cancellation to the original signed device
// connection. No operation, grant or connection identifier comes from a page.
func (b *Broker) EndHostTerminal(c deviceidentity.OwnerChallenge) {
	if b == nil || c.Purpose != protocol.HostShellMethod || len(c.GrantID) == 0 || len(c.GrantID) > 128 || c.ConnectionID == "" || !strings.HasPrefix(c.Route, "id/") {
		return
	}
	b.mu.RLock()
	p := b.peers[c.Route]
	b.mu.RUnlock()
	if p == nil || p.desktop || p.device != c.Route || p.connectionID != c.ConnectionID {
		return
	}
	p.stateMu.RLock()
	supported := slices.Contains(p.capabilities.Features, protocol.HostShellMethod)
	p.stateMu.RUnlock()
	if !supported {
		return
	}
	ctx, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	_ = p.writeJSON(ctx, protocol.Request{ID: protocol.HostShellCancelPrefix + c.GrantID, Method: protocol.MethodRPCCancel})
}

// MatchOwnerLink binds a separately signed consent to the same authenticated
// OAuth socket. It exposes only a close signal, never a peer, bearer, token
// fingerprint or RPC dispatcher. Call without the OAuth server lock.
func (b *Broker) MatchOwnerLink(route, connectionID, fingerprint string) (<-chan struct{}, bool) {
	if b == nil || !strings.HasPrefix(route, "id/") || connectionID == "" || len(fingerprint) != 64 {
		return nil, false
	}
	b.authMu.RLock()
	check := b.authorizer
	b.authMu.RUnlock()
	if check == nil || !check(route, fingerprint) {
		return nil, false
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	p := b.peers[route]
	if p == nil || p.device != route || p.connectionID != connectionID ||
		subtle.ConstantTimeCompare([]byte(p.credentialHash), []byte(fingerprint)) != 1 {
		return nil, false
	}
	select {
	case <-p.done:
		return nil, false
	default:
		return p.done, true
	}
}
