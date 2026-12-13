package relay

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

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

func (b *Broker) OwnerDesktopCall(ctx context.Context, f protocol.DesktopFrame) (protocol.DesktopReply, error) {
	var zero protocol.DesktopReply
	denied := errors.New("private desktop unavailable")
	if ctx == nil || !f.Valid() || !b.DesktopReserved(f.Scope.Route, f.Scope.ConnectionID) {
		return zero, denied
	}
	payload, err := json.Marshal(f)
	if err != nil || len(payload) > protocol.MaxDesktopRequest {
		return zero, denied
	}
	raw, err := b.call(ctx, f.Scope.Route, protocol.OwnerDesktopMethod, payload, f.Scope.ConnectionID)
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
