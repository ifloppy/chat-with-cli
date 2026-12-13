package oauthserver

import (
	"net/http"
	"testing"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
)

func TestHostTerminalOnlyExactPublicOwner(t *testing.T) {
	f := newOwnerLeaseFixture(t)
	s := f.s
	pin := HostTerminalConfig{true, f.cfg.OwnerID, f.cfg.Route}
	mux := http.NewServeMux()
	if s.RegisterHostTerminal(mux, f.b, HostTerminalConfig{}) != nil {
		t.Fatal("disabled registration failed")
	}
	if _, matched := mux.Handler(f.page(f.sid)); matched != "" {
		t.Fatal("disabled route exposed")
	}
	if s.RegisterHostTerminal(mux, f.b, pin) == nil {
		t.Fatal("private mode accepted a host pin")
	}
	s.mu.Lock()
	s.cfg.Mode = ModePublic
	s.cfg.AllowLegacyUnboundAgents = true
	s.mu.Unlock()
	if s.RegisterHostTerminal(mux, f.b, pin) == nil {
		t.Fatal("unbound Agents allowed")
	}
	s.mu.Lock()
	s.cfg.AllowLegacyUnboundAgents = false
	s.mu.Unlock()
	for _, bad := range []HostTerminalConfig{{true, "other", pin.Route}, {true, pin.OwnerID, "id/other"}, {true, pin.OwnerID, "legacy"}} {
		if s.RegisterHostTerminal(mux, f.b, bad) == nil {
			t.Fatal("wrong owner or enrollment accepted")
		}
	}
	if err := s.RegisterHostTerminal(mux, f.b, pin); err != nil {
		t.Fatal(err)
	}
	if f.s.preparePrivateOwner(f.page(f.sid), f.b, f.cfg) != nil {
		t.Fatal("private desktop purpose crossed modes")
	}
	f.cfg.Purpose = deviceidentity.HostShell
	g := f.prepare(t)
	r := f.post(g, f.sid)
	if _, ok := g.confirmBrowser(r); ok {
		t.Fatal("missing password accepted")
	}
	r.PostForm.Set("password", "not-the-password")
	if _, ok := g.confirmBrowser(r); ok {
		t.Fatal("wrong password accepted")
	}
	r.PostForm.Set("password", "fixture-owner-password-0123")
	ch, ok := g.confirmBrowser(r)
	if !ok {
		t.Fatal("valid owner refused")
	}
	if _, ok := g.confirmBrowser(r); ok {
		t.Fatal("consent replay accepted")
	}
	proof := f.sign(t, ch, f.token)
	for _, modify := range []func(*deviceidentity.OwnerChallenge){
		func(c *deviceidentity.OwnerChallenge) { c.Purpose = deviceidentity.OwnerShell },
		func(c *deviceidentity.OwnerChallenge) { c.BrowserID = "different" },
		func(c *deviceidentity.OwnerChallenge) { c.ConnectionID = "different" },
		func(c *deviceidentity.OwnerChallenge) { c.ProjectWrite = true },
	} {
		other := ch
		modify(&other)
		if other.Verify(f.d.PublicKey(), proof) {
			t.Fatal("device approval changed scope")
		}
	}
	lease := g.confirmDevice(t.Context(), proof)
	if lease == nil {
		t.Fatal("valid device refused")
	}
	defer lease.cancel()
	if _, ok := lease.shell(r); !ok {
		t.Fatal("fresh session denied")
	}
	if _, ok := lease.shell(r); ok || lease.allows(r, ownerView) {
		t.Fatal("lease reuse or desktop action allowed")
	}
	s.mu.Lock()
	s.hostTerminal.Enabled = false
	s.mu.Unlock()
	if lease.allows(r, ownerWrite) {
		t.Fatal("disabled pin did not revoke stream")
	}
	select {
	case <-lease.lifetime.Done():
	case <-time.After(time.Second):
		t.Fatal("stale authorization retained")
	}
}
