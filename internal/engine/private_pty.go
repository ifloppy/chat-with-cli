package engine

import (
	"context"
	"errors"
	"io"
)

// PrivatePTYSource must come from local device settings. This is not a wire
// type or a substitute for authentication. Only an authenticated private
// owner session can supply the lifetime context and live owner check; never
// derive either from a shared workbench grant, task ID, or browser fields.
type PrivatePTYSource struct {
	Enabled    bool
	Root       string
	AllowWrite bool
	// Fast, concurrency-safe, non-blocking check of the same owner, connection,
	// current device opt-in and grant. Cancel the parent on loss of any of them.
	OwnerActive func() bool
}

// PrivatePTY is deliberately separate from public workbench providers and
// persistent MCP tasks. The handle is the only access to the stream.
type PrivatePTY interface {
	io.ReadWriteCloser
	Resize(cols, rows uint16) error
	Done() <-chan struct{}
}

var errPrivatePTY = errors.New("private device terminal unavailable")

type privatePTYLease struct {
	hostScope string // verified transient cgroup; empty for private project sessions
	cancel    context.CancelFunc
	done      chan struct{}
}

func (e *Engine) endPrivatePTY() {
	e.privatePTYMu.Lock()
	lease := e.privatePTY
	e.privatePTYMu.Unlock()
	if lease != nil {
		lease.cancel()
		<-lease.done
	}
}
