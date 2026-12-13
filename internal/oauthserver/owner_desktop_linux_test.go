//go:build linux && !android

package oauthserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
)

// A desktop request is never an instruction to evict a normal Agent, not
// even when signed by the very same owner and device.
func TestPrivateDesktopOrdinaryAgentUnchanged(t *testing.T) {
	f := newOwnerLeaseFixture(t)
	f.b.SetCallGuard(f.s.BeginDeviceCall)
	mux := f.ts.Config.Handler.(*http.ServeMux)
	c := PrivateDesktopConfig{Enabled: true, Route: f.cfg.Route, OwnerID: f.cfg.OwnerID}
	if err := f.s.RegisterPrivateDesktop(mux, f.b, PrivateDesktopConfig{}); err != nil {
		t.Fatal(err)
	}
	if _, pattern := mux.Handler(httptest.NewRequest("GET", ownerDesktopPath, nil)); pattern != "" {
		t.Fatal("route enabled by default")
	}
	for _, bad := range []PrivateDesktopConfig{
		{Enabled: true, Route: c.Route, OwnerID: "not-owner"},
		{Enabled: true, Route: "id/other", OwnerID: c.OwnerID},
		{Enabled: true, Route: c.Route},
	} {
		if f.s.RegisterPrivateDesktop(mux, f.b, bad) == nil {
			t.Fatal("invalid desktop config accepted")
		}
	}
	if err := f.s.RegisterPrivateDesktop(mux, f.b, c); err != nil {
		t.Fatal(err)
	}
	original := f.b.DeviceStatuses()[c.Route].ConnectionID
	page := f.page(f.sid)
	page.URL.Path = ownerDesktopPath
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, page)
	if w.Code != 403 {
		t.Fatal("ordinary socket offered desktop", w.Code)
	}
	resource := f.ts.URL + "/agent/" + c.Route
	challenge, err := f.s.issueAgentChallenge(resource, tokenKey(f.token), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	signature, err := f.d.SignProof(resource, f.token, challenge)
	if err != nil {
		t.Fatal(err)
	}
	h := http.Header{}
	h.Set("Authorization", "Bearer "+f.token)
	h.Set(deviceidentity.HeaderProof, signature)
	h.Set(deviceidentity.HeaderChallenge, challenge)
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	conn, resp, err := websocket.Dial(ctx, "wss"+strings.TrimPrefix(resource, "https")+protocol.DesktopSocketSuffix, &websocket.DialOptions{HTTPClient: f.ts.Client(), HTTPHeader: h})
	if conn != nil {
		conn.CloseNow()
	}
	if err == nil || resp == nil || resp.StatusCode != 409 {
		t.Fatal("desktop replaced a live Agent", err)
	}
	f.b.EndOwnerDesktop(c.Route, original)
	status := f.b.DeviceStatuses()[c.Route]
	if !status.Online || status.ConnectionID != original || f.b.DesktopReserved(c.Route, original) {
		t.Fatal("ordinary Agent changed")
	}
}

func TestPrivateDesktopRejectsMixedScopesAndInput(t *testing.T) {
	f := newOwnerLeaseFixture(t)
	ch := f.prepare(t).challenge
	frame := protocol.DesktopFrame{Op: protocol.DesktopInput, Scope: ch, Event: "click", X: 1279, Y: 799, Receipt: strings.Repeat("a", 24)}
	if !frame.Valid() {
		t.Fatal("valid desktop event refused")
	}
	for _, mutate := range []func(*protocol.DesktopFrame){
		func(d *protocol.DesktopFrame) { d.Scope.Purpose = deviceidentity.OwnerShell },
		func(d *protocol.DesktopFrame) { d.Scope.AllowInput = false },
		func(d *protocol.DesktopFrame) { d.Scope.ProjectWrite = true },
		func(d *protocol.DesktopFrame) { d.Scope.ExpiresAt = time.Now().Unix() - 1 },
		func(d *protocol.DesktopFrame) { d.Op = protocol.DesktopView },
		func(d *protocol.DesktopFrame) { d.Event = "paste" },
		func(d *protocol.DesktopFrame) { d.Key = "a" },
		func(d *protocol.DesktopFrame) { d.Event = "key"; d.X, d.Y = 0, 0; d.Key = "Ctrl+F" },
		func(d *protocol.DesktopFrame) { d.X = 1280 },
		func(d *protocol.DesktopFrame) { d.Y = -1 },
		func(d *protocol.DesktopFrame) { d.Receipt = "" },
	} {
		d := frame
		mutate(&d)
		if d.Valid() {
			t.Fatal("unsafe event or authority accepted")
		}
	}
}
