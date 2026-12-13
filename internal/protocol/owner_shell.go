package protocol

import (
	"time"

	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
)

// Private owner operations are not MCP tools or guest workbench actions.
// The Relay selects one of these constants; browser input never selects an RPC.
const (
	OwnerShellMethod      = deviceidentity.OwnerShell
	HostShellMethod       = deviceidentity.HostShell
	HostShellCancelPrefix = "host-shell-stop:"
	MaxOwnerShellFrame    = 16 << 10
)

type OwnerShellOp string

const (
	ShellConsent OwnerShellOp = "consent"
	ShellOpen    OwnerShellOp = "open"
	ShellRead    OwnerShellOp = "read"
	ShellWrite   OwnerShellOp = "write"
	ShellResize  OwnerShellOp = "resize"
	ShellStop    OwnerShellOp = "stop"
)

// Every operation carries the same signed scope, not a task ID or an
// identity, command, path or environment supplied by the browser.
type OwnerShellFrame struct {
	Scope      deviceidentity.OwnerChallenge
	Op         OwnerShellOp
	Data       []byte
	Cols, Rows uint16
}

type OwnerShellReply struct {
	Proof *deviceidentity.OwnerProof
	Data  []byte
}

func (f OwnerShellFrame) Valid() bool {
	c := f.Scope
	now := time.Now().Unix()
	if (c.Purpose != deviceidentity.OwnerShell && c.Purpose != deviceidentity.HostShell) || c.Purpose == deviceidentity.HostShell && c.ProjectWrite || !c.AllowInput || c.OwnerID == "" || c.Route == "" || c.Origin == "" ||
		c.BrowserID == "" || c.GrantID == "" || c.ConnectionID == "" || c.ExpiresAt <= now || c.ExpiresAt > now+300 ||
		c.ConfirmBy > c.ExpiresAt {
		return false
	}
	switch f.Op {
	case ShellConsent, ShellOpen:
		return now < c.ConfirmBy && len(f.Data) == 0 && f.Cols == 0 && f.Rows == 0
	case ShellRead, ShellStop:
		return len(f.Data) == 0 && f.Cols == 0 && f.Rows == 0
	case ShellResize:
		return len(f.Data) == 0 && f.Cols >= 10 && f.Cols <= 500 && f.Rows >= 3 && f.Rows <= 300
	case ShellWrite:
		return len(f.Data) > 0 && len(f.Data) <= 8192 && f.Cols == 0 && f.Rows == 0
	}
	return false
}
