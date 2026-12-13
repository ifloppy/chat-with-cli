package engine

import (
	"context"

	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
)

// HostTerminal uses the already enrolled OS account. A fresh, non-transferable
// local decision precedes every Open; the browser never chooses the executable,
// working directory, environment, user ID, or a task to attach.
type HostTerminal interface {
	EnabledFor(*Engine) bool
	Request(context.Context, deviceidentity.OwnerChallenge) (HostApproval, error)
}

type HostApproval interface {
	Active() bool
	Open(context.Context, func() bool) (PrivatePTY, error)
	Close()
}
