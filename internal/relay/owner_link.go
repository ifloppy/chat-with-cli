package relay

import (
	"crypto/subtle"
	"strings"
)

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
