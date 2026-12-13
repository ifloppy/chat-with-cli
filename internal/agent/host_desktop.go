package agent

import (
	"context"
	"net/http"
	"sync"

	"github.com/ifloppy/chat-with-cli/internal/protocol"
)

// Explicit per-install pin. The gate survives connection changes. A pending
// human consent holds the device exclusively, so an MCP call cannot answer
// the prompt or steal focus while the user is deciding.
type HostDesktopConfig struct {
	OwnerID, Origin string
	// Device-local, revocable generation. Never read from the Relay.
	AutoApprove func() string
	gate        sync.RWMutex
}

type desktopLinkKey struct{}
type desktopAuthorityKey struct{}
type desktopAuthority interface {
	dispatch(protocol.Request) protocol.Response
	abort(string)
}

func desktopLinkContext(ctx context.Context, r *http.Response) context.Context {
	if r != nil && len(r.Header.Values(protocol.DesktopConnectionHeader)) == 1 {
		id := r.Header.Get(protocol.DesktopConnectionHeader)
		if len(id) == 32 {
			return context.WithValue(ctx, desktopLinkKey{}, id)
		}
	}
	return ctx
}

func currentDesktopLink(ctx context.Context) desktopAuthority {
	d, _ := ctx.Value(desktopAuthorityKey{}).(desktopAuthority)
	return d
}
