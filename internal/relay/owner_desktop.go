package relay

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"net/http"
	"strings"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/authzctx"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
)

// Dedicated signed socket only. Its existence reserves this route even for
// other callers with the same account. No change to ordinary peers.
func (b *Broker) AcceptOwnerDesktop(w http.ResponseWriter, r *http.Request, route, owner string) {
	user, ok := authzctx.UserID(r.Context())
	b.authMu.RLock()
	guarded := b.authorizer != nil && b.callGuard != nil
	b.authMu.RUnlock()
	if !guarded || !ok || user != owner || owner == "" || !strings.HasPrefix(route, "id/") || !authzctx.Allowed(r.Context()) {
		http.Error(w, "private connection unavailable", http.StatusForbidden)
		return
	}
	b.acceptPeer(w, r, route, true)
}

func (b *Broker) DesktopReserved(route, connection string) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	p := b.peers[route]
	return p != nil && p.desktop && p.connectionID == connection
}

// Never disconnect another peer, including a reconnected ordinary Agent.
func (b *Broker) EndOwnerDesktop(route, connection string) {
	b.mu.RLock()
	p := b.peers[route]
	b.mu.RUnlock()
	if p != nil && p.desktop && p.connectionID == connection {
		p.close("private desktop ended")
	}
}

// Host desktop rides the ordinary socket, but only with its own advertised
// method and exact, current, signed peer. The two desktop purposes must never
// cross between sockets or be callable through generic Broker.Call.
func (b *Broker) HasDesktopLink(c deviceidentity.OwnerChallenge) bool {
	if c.Purpose == protocol.OwnerDesktopMethod {
		return b.DesktopReserved(c.Route, c.ConnectionID) && b.DeviceSupportsFeature(c.Route, c.Purpose)
	}
	if c.Purpose != protocol.HostDesktopMethod || c.ConnectionID == "" || !strings.HasPrefix(c.Route, "id/") {
		return false
	}
	b.mu.RLock()
	p := b.peers[c.Route]
	b.mu.RUnlock()
	return p != nil && !p.desktop && p.connectionID == c.ConnectionID && b.DeviceSupportsFeature(c.Route, c.Purpose)
}

// Reserve the managed connection, not a second desktop socket. This is
// independent of the Agent's local busy gate. A reconnect must not silently
// take over during a pending user prompt or an active desktop.
func (b *Broker) reserveHostDesktop(c deviceidentity.OwnerChallenge) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.peers[c.Route]
	if p == nil || p.desktop || p.connectionID != c.ConnectionID || p.hostUntil > time.Now().Unix() || p.hostCanceled.Blocks(c, time.Now().Unix()) {
		return false
	}
	p.hostGrant, p.hostUntil = c.GrantID, c.ExpiresAt
	return true
}

// Cancellation is the only unsolicited message. Never touch other jobs,
// credentials or a replacement connection when a tab goes away.
func (b *Broker) EndHostDesktop(c deviceidentity.OwnerChallenge) {
	if c.Purpose != protocol.HostDesktopMethod || c.GrantID == "" {
		return
	}
	b.mu.Lock()
	p := b.peers[c.Route]
	if p == nil || p.desktop || p.connectionID != c.ConnectionID {
		b.mu.Unlock()
		return
	}
	p.hostCanceled.Stop(c.GrantID, time.Now().Unix())
	if p.hostGrant != c.GrantID {
		b.mu.Unlock()
		return
	}
	p.hostGrant, p.hostUntil = "", 0
	b.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = p.writeJSON(ctx, protocol.Request{ID: protocol.HostDesktopCancelPrefix + c.GrantID, Method: protocol.MethodRPCCancel})
}

func (b *Broker) OwnerDesktopCall(ctx context.Context, f protocol.DesktopFrame) (protocol.DesktopReply, error) {
	var zero protocol.DesktopReply
	denied := errors.New("private desktop unavailable")
	if ctx == nil || !f.Valid() || !b.HasDesktopLink(f.Scope) {
		return zero, denied
	}
	payload, err := json.Marshal(f)
	if err != nil || len(payload) > protocol.MaxDesktopRequest {
		return zero, denied
	}
	if f.Op == protocol.DesktopConsent && f.Scope.Purpose == protocol.HostDesktopMethod && !b.reserveHostDesktop(f.Scope) {
		return zero, denied
	}
	raw, err := b.call(ctx, f.Scope.Route, f.Scope.Purpose, payload, f.Scope.ConnectionID)
	var reply protocol.DesktopReply
	if err != nil || len(raw) > 2<<20 || json.Unmarshal(raw, &reply) != nil ||
		(reply.Proof != nil) != (f.Op == protocol.DesktopConsent) {
		return zero, denied
	}
	if f.Op == protocol.DesktopView {
		if len(reply.JPEG) == 0 || len(reply.JPEG) > protocol.MaxDesktopJPEG || len(reply.Receipt) < 16 || len(reply.Receipt) > 64 {
			return zero, denied
		}
	} else if len(reply.JPEG) != 0 || reply.Receipt != "" {
		return zero, denied
	}
	return reply, nil
}
