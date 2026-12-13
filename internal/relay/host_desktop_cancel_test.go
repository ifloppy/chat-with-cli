package relay

import (
	"strconv"
	"testing"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
)

func TestHostDesktopStopBeforeReserve(t *testing.T) {
	b := NewBroker()
	now := time.Now().Unix()
	c := deviceidentity.OwnerChallenge{Purpose: protocol.HostDesktopMethod, ConnectionID: "socket", Route: "id/fixture",
		GrantID: "canceled", ConfirmBy: now + 60, ExpiresAt: now + 280}
	p := &peer{device: c.Route, connectionID: c.ConnectionID}
	b.peers[c.Route] = p
	// No network write can happen: a queued worker has not reserved a peer.
	b.EndHostDesktop(c)
	if b.reserveHostDesktop(c) || b.reserveHostDesktop(c) {
		t.Fatal("a delayed worker reserved a canceled desktop")
	}
	c.GrantID = "next"
	unrelated := c
	unrelated.ConnectionID = "retired"
	b.EndHostDesktop(unrelated)
	if !b.reserveHostDesktop(c) || p.hostGrant != c.GrantID {
		t.Fatal("unrelated grant or connection affected")
	}
}

func TestHostDesktopStopWindowIsBounded(t *testing.T) {
	var stopped protocol.DesktopCancellations
	const now = 100
	for i := range 34 {
		stopped.Stop(strconv.Itoa(i), now)
	}
	for i := range 34 {
		c := deviceidentity.OwnerChallenge{GrantID: strconv.Itoa(i), ConfirmBy: now + 75}
		if !stopped.Blocks(c, now+74) {
			t.Fatal("unexpired cancellation was evicted")
		}
	}
	fresh := deviceidentity.OwnerChallenge{GrantID: "later", ConfirmBy: now + 130}
	if stopped.Blocks(fresh, now+80) {
		t.Fatal("stale cancellation blocked later approvals")
	}
}
