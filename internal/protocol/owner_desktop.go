package protocol

import (
	"crypto/sha256"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
)

const (
	OwnerDesktopMethod       = deviceidentity.CurrentDesktop
	HostDesktopMethod        = deviceidentity.HostDesktop
	HostDesktopRequestHeader = "X-CWC-Host-Desktop"
	HostDesktopCancelPrefix  = "host-desktop:"
	DesktopSocketSuffix      = "/private-desktop"
	DesktopConnectionHeader  = "X-CWC-Desktop-Connection"
	MaxDesktopRequest        = 4 << 10
	MaxDesktopJPEG           = 1 << 20
)

type DesktopOp string

const (
	DesktopConsent DesktopOp = "consent"
	DesktopOpen    DesktopOp = "open"
	DesktopView    DesktopOp = "frame"
	DesktopInput   DesktopOp = "input"
	DesktopStop    DesktopOp = "stop"
)

type DesktopFrame struct {
	Scope               deviceidentity.OwnerChallenge
	Op                  DesktopOp
	Receipt, Event, Key string
	X, Y, X2, Y2        int
}

type DesktopReply struct {
	Proof   *deviceidentity.OwnerProof
	JPEG    []byte
	Receipt string
}

func (f DesktopFrame) Valid() bool {
	c := f.Scope
	now := time.Now().Unix()
	if (c.Purpose != OwnerDesktopMethod && c.Purpose != HostDesktopMethod) || !c.AllowInput || c.ProjectWrite || c.OwnerID == "" || c.Route == "" || c.ConnectionID == "" ||
		c.Origin == "" || c.BrowserID == "" || c.GrantID == "" || c.ExpiresAt <= now || c.ExpiresAt > now+300 || c.ConfirmBy > c.ExpiresAt {
		return false
	}
	if (f.X2 != 0 || f.Y2 != 0) && (f.Op != DesktopInput || f.Event != "drag") {
		return false
	}
	if f.Op != DesktopInput {
		if f.Receipt != "" || f.Event != "" || f.Key != "" || f.X != 0 || f.Y != 0 {
			return false
		}
		switch f.Op {
		case DesktopConsent, DesktopOpen:
			return c.ConfirmBy > now && c.ConfirmBy <= now+75
		case DesktopStop, DesktopView:
			return true
		}
		return false
	}
	if len(f.Receipt) < 16 || len(f.Receipt) > 64 {
		return false
	}
	switch f.Event {
	case "click", "right", "move", "wheelUp", "wheelDown", "drag":
		if (f.Event == "right" || f.Event == "wheelUp" || f.Event == "wheelDown" || f.Event == "drag") && c.Purpose != HostDesktopMethod {
			return false
		}
		return f.Key == "" && f.X >= 0 && f.Y >= 0 && f.X < 1280 && f.Y < 800 && f.X2 >= 0 && f.Y2 >= 0 && f.X2 < 1280 && f.Y2 < 800
	case "shortcut":
		return c.Purpose == HostDesktopMethod && f.X == 0 && f.Y == 0 && ValidDesktopShortcut(f.Key)
	case "key":
		if f.X != 0 || f.Y != 0 {
			return false
		}
		switch f.Key {
		case "Enter", "Tab", "BackSpace", "Delete", "Left", "Right", "Up", "Down", "Home", "End":
			return true
		}
		r, n := utf8.DecodeRuneInString(f.Key)
		return n == len(f.Key) && r != utf8.RuneError && unicode.IsPrint(r)
	}
	return false
}

// Fixed complete shortcuts only. Never transport raw key state or an
// arbitrary modifier list. System shortcuts are intentionally excluded.
func ValidDesktopShortcut(key string) bool {
	switch key {
	case "ctrl+a", "ctrl+c", "ctrl+v", "ctrl+x", "ctrl+z", "ctrl+y", "ctrl+s", "ctrl+f",
		"ctrl+shift+c", "ctrl+shift+v", "ctrl+shift+z",
		"ctrl+left", "ctrl+right", "ctrl+home", "ctrl+end",
		"shift+left", "shift+right", "shift+up", "shift+down", "shift+home", "shift+end":
		return true
	}
	return false
}

// DesktopCancellations is owned by one socket and serialized by its admission
// lock. Stop may arrive before the approval worker, even on an ordered socket.
// Retain at most 32 digests for the full valid confirmation window. Saturation
// rejects new approvals temporarily instead of evicting an unexpired stop.
type DesktopCancellations struct {
	stopped      map[[32]byte]int64
	blockedUntil int64
}

func (d *DesktopCancellations) Stop(grant string, now int64) {
	if grant == "" {
		return
	}
	if d.stopped == nil {
		d.stopped = make(map[[32]byte]int64)
	}
	for id, until := range d.stopped {
		if until <= now {
			delete(d.stopped, id)
		}
	}
	id := sha256.Sum256([]byte(grant))
	if _, found := d.stopped[id]; !found && len(d.stopped) >= 32 {
		d.blockedUntil = now + 76
		return
	}
	d.stopped[id] = now + 76
}

func (d *DesktopCancellations) Blocks(c deviceidentity.OwnerChallenge, now int64) bool {
	return c.GrantID == "" || c.ConfirmBy <= now || c.ConfirmBy > now+75 ||
		d.blockedUntil > now || d.stopped[sha256.Sum256([]byte(c.GrantID))] > now
}
