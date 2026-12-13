//go:build linux && !android

package oauthserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/authzctx"
	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
)

func TestPrivateTerminalRegistration(t *testing.T) {
	f := newOwnerLeaseFixture(t)
	s := f.s
	mux := http.NewServeMux()
	cfg := PrivateTerminalConfig{OwnerID: f.cfg.OwnerID, Route: f.cfg.Route}
	if err := s.RegisterPrivateTerminal(mux, f.b, cfg); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", f.ts.URL+ownerTerminalPath, nil))
	if w.Code != 404 {
		t.Fatal("disabled route reachable", w.Code)
	}
	cfg.Enabled = true
	for _, change := range []func(){
		func() { s.cfg.Mode = ModePublic },
		func() { s.cfg.ModeConfigured = false },
		func() { s.cfg.AllowLegacyUnboundAgents = true },
		func() { cfg.OwnerID = "guest" },
		func() { cfg.Route = "legacy" },
	} {
		old := cfg
		s.mu.Lock()
		change()
		s.mu.Unlock()
		if err := s.RegisterPrivateTerminal(http.NewServeMux(), f.b, cfg); err == nil {
			t.Fatal("invalid resource enabled")
		}
		cfg = old
		s.mu.Lock()
		s.cfg.Mode = ModePrivate
		s.cfg.ModeConfigured = true
		s.cfg.AllowLegacyUnboundAgents = false
		s.mu.Unlock()
	}
	if err := s.RegisterPrivateTerminal(mux, f.b, cfg); err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", f.ts.URL+ownerTerminalPath, nil))
	if w.Code != 403 {
		t.Fatal("anonymous client or missing device opt-in accepted", w.Code)
	}
}

func TestPrivateTerminalWriteScopeAndBrokerGuard(t *testing.T) {
	f := newOwnerLeaseFixture(t)
	f.cfg.Purpose = deviceidentity.OwnerShell
	f.cfg.ProjectWrite = true
	g := f.prepare(t)
	r := f.post(g, f.sid)
	if _, ok := g.confirmBrowser(r); ok {
		t.Fatal("stdin consent granted project writes")
	}
	r.PostForm.Set("project_write", "yes")
	c, ok := g.confirmBrowser(r)
	if !ok || !c.ProjectWrite {
		t.Fatal("missing explicit project consent")
	}
	proof := f.sign(t, c, f.token)
	tampered := c
	tampered.ProjectWrite = false
	if tampered.Verify(g.key, proof) {
		t.Fatal("project permission not signed")
	}
	l := g.confirmDevice(t.Context(), proof)
	if l == nil {
		t.Fatal("signed device denied")
	}
	defer l.cancel()
	if _, ok := l.shell(r); !ok {
		t.Fatal("private lease not consumed")
	}
	owner := c.OwnerID
	ctx := authzctx.WithUserID(context.Background(), owner)
	if _, _, err := f.s.BeginDeviceCall(ctx, c.Route, protocol.OwnerShellMethod); err == nil {
		t.Fatal("ordinary account token accepted")
	}
	d := ownerShellDispatch{g, l, protocol.ShellRead}
	ctx = context.WithValue(ctx, ownerShellDispatchKey{}, d)
	if !d.allowed(r) || d.allowed(f.post(g, "wrong-session")) {
		t.Fatal("browser binding not enforced")
	}
	f.s.mu.Lock()
	f.s.usageMeteringEnabled = true
	f.s.mu.Unlock()
	if _, _, err := f.s.BeginDeviceCall(ctx, c.Route, protocol.OwnerShellMethod); err == nil {
		t.Fatal("missing billing route accepted")
	}
	f.s.mu.Lock()
	f.s.usageMeteringEnabled = false
	record := f.s.deviceRecords[c.Route]
	record.ExclusiveControl = true
	f.s.deviceRecords[c.Route] = record
	f.s.deviceControls[c.Route] = &deviceControlState{Holder: "other-owner", Until: time.Now().Add(time.Minute), Active: map[string]int{"other-owner": 1}}
	f.s.mu.Unlock()
	if _, _, err := f.s.BeginDeviceCall(ctx, c.Route, protocol.OwnerShellMethod); err == nil {
		t.Fatal("exclusive lease ignored")
	}
}
