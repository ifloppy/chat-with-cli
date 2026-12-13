//go:build linux && !android

package oauthserver

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
)

// No graphical provider is launched here. This checks that owner login plus
// a signed ordinary Agent is still not authority for a live desktop.
func TestHostDesktopSeparatePublicAuthority(t *testing.T) {
	f := newOwnerLeaseFixture(t)
	s := f.s
	mux := http.NewServeMux()
	pin := HostDesktopConfig{Enabled: true, Origin: f.ts.URL, OwnerID: f.cfg.OwnerID, Route: f.cfg.Route}
	if s.RegisterHostDesktop(mux, f.b, pin) == nil {
		t.Fatal("private mode accepted a public pin")
	}
	s.mu.Lock()
	s.cfg.Mode = ModePublic
	s.mu.Unlock()
	if err := s.RegisterHostDesktop(mux, f.b, HostDesktopConfig{}); err != nil {
		t.Fatal(err)
	}
	if _, p := mux.Handler(httptest.NewRequest("GET", hostDesktopPath, nil)); p != "" {
		t.Fatal("enabled by default")
	}
	for _, change := range []func(*HostDesktopConfig){
		func(d *HostDesktopConfig) { d.Origin = "https://another.invalid" },
		func(d *HostDesktopConfig) { d.OwnerID = "guest" },
		func(d *HostDesktopConfig) { d.Route = "d/2" },
	} {
		d := pin
		change(&d)
		if s.RegisterHostDesktop(mux, f.b, d) == nil {
			t.Fatal("invalid pin accepted")
		}
	}
	if err := s.RegisterHostDesktop(mux, f.b, pin); err != nil {
		t.Fatal(err)
	}
	r := f.page(f.sid)
	r.URL.Path = hostDesktopPath
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("ordinary socket offered desktop")
	}
	if s.preparePrivateOwner(r, f.b, f.cfg) != nil {
		t.Fatal("private scope usable publicly")
	}
	f.cfg.Purpose = deviceidentity.HostDesktop
	// The stop POST can reach the server before the approve POST.
	early := f.prepare(t)
	h := &ownerDesktop{s: s, b: f.b, resource: f.cfg, pending: early}
	stop := f.post(early, f.sid)
	clear(stop.PostForm)
	w = httptest.NewRecorder()
	h.action(w, stop, protocol.DesktopStop)
	if w.Code != 204 || h.pending != nil {
		t.Fatal("stop before approval was lost")
	}
	late := f.post(early, f.sid)
	w = httptest.NewRecorder()
	h.approve(w, late)
	if w.Code != 403 || early.confirmed.Load() {
		t.Fatal("approval resurrected after stop")
	}
	g := f.prepare(t)
	req := f.post(g, f.sid)
	req.PostForm.Set("password", "fixture-owner-password-0123")
	if _, ok := g.confirmBrowser(req); ok {
		t.Fatal("password submission should not be necessary or accepted")
	}
	req.PostForm.Del("password")
	s.mu.Lock()
	owner := s.users[f.cfg.OwnerID]
	changed := owner
	changed.PasswordHash += "-changed"
	s.users[f.cfg.OwnerID] = changed
	s.mu.Unlock()
	if _, ok := g.confirmBrowser(req); ok {
		t.Fatal("credential change did not invalidate request")
	}
	s.mu.Lock()
	s.users[f.cfg.OwnerID] = owner
	s.mu.Unlock()
	ch, ok := g.confirmBrowser(req)
	if !ok {
		t.Fatal("browser approval")
	}
	f.cfg.Purpose = deviceidentity.CurrentDesktop
	bad := ch
	bad.Purpose = f.cfg.Purpose
	if g.confirmDevice(t.Context(), f.sign(t, bad, f.token)) != nil {
		t.Fatal("old private signature")
	}
	f.cfg.Purpose = deviceidentity.HostDesktop
	proof := f.sign(t, ch, f.token)
	l := g.confirmDevice(t.Context(), proof)
	if l != nil {
		l.cancel()
		t.Fatal("lease granted on ordinary connection without desktop capability")
	}
	if f.b.HasDesktopLink(ch) {
		t.Fatal("ordinary Agent became host desktop")
	}
	s.mu.Lock()
	s.hostDesktop.Enabled = false
	allowed := g.validLocked(proof.Fingerprint, time.Now())
	s.mu.Unlock()
	if allowed {
		t.Fatal("disabled host grant still valid")
	}
}
func TestHostDesktopProtocolOnlyBalancedGestures(t *testing.T) {
	f := newOwnerLeaseFixture(t)
	c := f.prepare(t).challenge
	frame := protocol.DesktopFrame{Op: protocol.DesktopInput, Scope: c, Receipt: "0123456789abcdef", Event: "drag", X2: 300, Y2: 310}
	if frame.Valid() {
		t.Fatal("host gestures active on private socket")
	}
	for _, probe := range []protocol.DesktopFrame{
		{Op: protocol.DesktopInput, Event: "right", Receipt: frame.Receipt, Scope: c},
		{Op: protocol.DesktopInput, Event: "shortcut", Key: "ctrl+a", Receipt: frame.Receipt, Scope: c},
	} {
		if probe.Valid() {
			t.Fatal("new input in private mode", probe.Event)
		}
		probe.Scope.Purpose = deviceidentity.HostDesktop
		if !probe.Valid() {
			t.Fatal("valid owner gesture rejected", probe.Event)
		}
		probe.Key = "ctrl+alt+delete"
		if probe.Valid() {
			t.Fatal("invalid gesture accepted", probe.Event)
		}
	}
	frame.Scope.Purpose = deviceidentity.HostDesktop
	if !frame.Valid() {
		t.Fatal("balanced drag denied")
	}
	frame.X2 = 1280
	if frame.Valid() {
		t.Fatal("out of bounds drag accepted")
	}
	frame.X2, frame.Y2 = 0, 0
	for _, op := range []string{"down", "dragStart", "paste", "shell"} {
		frame.Event = op
		if frame.Valid() {
			t.Fatal("unsupported action", op)
		}
	}
}

func TestHostDesktopExpiredLoginUsesAccount(t *testing.T) {
	f := newOwnerLeaseFixture(t)
	h := &ownerDesktop{s: f.s, b: f.b, resource: privateOwnerResource{Purpose: deviceidentity.HostDesktop}}
	r := f.page(f.sid)
	f.s.mu.Lock()
	login := f.s.sessions[tokenKey(f.sid)]
	login.Expires = time.Now().Add(-time.Minute).Unix()
	f.s.sessions[tokenKey(f.sid)] = login
	f.s.mu.Unlock()
	w := httptest.NewRecorder()
	h.page(w, r)
	if w.Code != 403 || w.Header().Get("X-CWC-Login") != "/account" || h.pending != nil {
		t.Fatal("expired login requested desktop")
	}
}
