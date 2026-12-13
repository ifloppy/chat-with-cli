//go:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

package oauthserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"github.com/ifloppy/chat-with-cli/internal/relay"
)

type ownerLeaseFixture struct {
	s          *Server
	b          *relay.Broker
	ts         *httptest.Server
	d          *deviceidentity.Identity
	cfg        privateOwnerResource
	sid, token string
}

// Disposable OAuth state and a real private TLS Agent socket. No computer,
// workbench, shell, desktop or browser route is registered.
func newOwnerLeaseFixture(t *testing.T) *ownerLeaseFixture {
	t.Helper()
	mux := http.NewServeMux()
	ts := httptest.NewUnstartedServer(mux)
	t.Cleanup(ts.Close)
	s, err := New(Config{PublicURL: "https://" + ts.Listener.Addr().String(), Mode: ModePrivate, ModeConfigured: true,
		EnforceSingleWriter: true, OwnerPassword: "fixture-owner-password-0123", StateDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	b := relay.NewBroker()
	b.SetAgentConnectionAuthorizer(func(route, hash string) bool { return s.VerifyAgentConnection(hash, route) })
	mux.Handle("GET /agent/id/{id}/challenge", s.AgentChallengeHandler())
	mux.Handle("/agent/id/{id}", s.ProtectScopedResource("agent:connect", b.AgentHandler()))
	ts.StartTLS()
	id, err := deviceidentity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	f := &ownerLeaseFixture{s: s, b: b, ts: ts, d: id}
	s.mu.Lock()
	owner := s.users[s.usernames["owner"]]
	f.cfg = privateOwnerResource{Enabled: true, OwnerID: owner.ID, Route: "id/" + id.ID(), Purpose: deviceidentity.CurrentDesktop, AllowInput: true}
	s.clients["lease-test"] = Client{ID: "lease-test", Approved: true, DeviceID: id.ID(), DevicePublicKey: deviceidentity.EncodePublicKey(id.PublicKey()), DeviceKeyVerified: true}
	resource := s.absolute("/agent/" + f.cfg.Route)
	err = s.authorizeResourceLocked(owner.ID, "lease-test", resource)
	if err == nil {
		f.token, _, _, err = s.issueTokensLocked("lease-test", owner.ID, resource, "agent:connect offline_access")
	}
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	f.sid, err = s.createSession(owner)
	if err != nil {
		t.Fatal(err)
	}
	f.connect(t)
	return f
}
func (f *ownerLeaseFixture) connect(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	before := f.b.DeviceStatuses()[f.cfg.Route].ConnectionID
	resource := f.ts.URL + "/agent/" + f.cfg.Route
	req, err := http.NewRequestWithContext(ctx, "GET", resource+"/challenge", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+f.token)
	resp, err := f.ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var reply struct{ Challenge string }
	if resp.StatusCode != 200 || json.NewDecoder(resp.Body).Decode(&reply) != nil {
		t.Fatal("challenge", resp.StatusCode)
	}
	proof, err := f.d.SignProof(resource, f.token, reply.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	h := req.Header.Clone()
	h.Set(deviceidentity.HeaderChallenge, reply.Challenge)
	h.Set(deviceidentity.HeaderProof, proof)
	c, _, err := websocket.Dial(ctx, "wss"+strings.TrimPrefix(resource, "https"), &websocket.DialOptions{HTTPClient: f.ts.Client(), HTTPHeader: h})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.CloseNow() })
	for {
		status := f.b.DeviceStatuses()[f.cfg.Route]
		if status.Online && status.ConnectionID != "" && status.ConnectionID != before {
			return
		}
		if ctx.Err() != nil {
			t.Fatal("signed device unavailable")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (f *ownerLeaseFixture) page(sid string) *http.Request {
	r := httptest.NewRequest("GET", f.ts.URL+"/account/private", nil)
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: sid})
	return r
}
func (f *ownerLeaseFixture) prepare(t *testing.T) *privateOwnerRequest {
	t.Helper()
	g := f.s.preparePrivateOwner(f.page(f.sid), f.b, f.cfg)
	if g == nil {
		t.Fatal("private owner denied")
	}
	return g
}
func (f *ownerLeaseFixture) post(g *privateOwnerRequest, sid string) *http.Request {
	input := "no"
	if g.challenge.AllowInput {
		input = "yes"
	}
	fields := url.Values{"confirm": {"yes"}, "purpose": {g.challenge.Purpose}, "route": {g.challenge.Route}, "input": {input}}
	r := httptest.NewRequest("POST", f.ts.URL+"/account/private", strings.NewReader(fields.Encode()))
	r.Header.Set("Origin", f.ts.URL)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("X-CWC-Owner-CSRF", g.csrf)
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: sid})
	if err := r.ParseForm(); err != nil {
		panic(err)
	}
	return r
}
func (f *ownerLeaseFixture) sign(t *testing.T, c deviceidentity.OwnerChallenge, token string) deviceidentity.OwnerProof {
	t.Helper()
	proof, err := f.d.ApproveOwnerChallenge(c, deviceidentity.OwnerDecision{Approved: true, Shown: c, Origin: f.ts.URL, Purpose: f.cfg.Purpose, AllowInput: f.cfg.AllowInput}, token)
	if err != nil {
		t.Fatal(err)
	}
	return proof
}
func (f *ownerLeaseFixture) accept(t *testing.T) (*privateOwnerLease, *http.Request) {
	t.Helper()
	g := f.prepare(t)
	r := f.post(g, f.sid)
	c, ok := g.confirmBrowser(r)
	if !ok {
		t.Fatal("owner confirmation")
	}
	proof := f.sign(t, c, f.token)
	l := g.confirmDevice(t.Context(), proof)
	if l == nil {
		t.Fatal("agent confirmation")
	}
	t.Cleanup(l.cancel)
	if g.confirmDevice(t.Context(), proof) != nil {
		t.Fatal("device approval replayed")
	}
	return l, r
}

func TestPrivateOwnerExplicitConsent(t *testing.T) {
	f := newOwnerLeaseFixture(t)
	s, cfg := f.s, f.cfg
	s.mu.Lock()
	owner := s.users[cfg.OwnerID]
	guest, err := s.createUserLocked("guest", "guest-fixture-password-1234")
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	guestID, err := s.createSession(guest)
	if err != nil {
		t.Fatal(err)
	}
	otherID, err := s.createSession(owner)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*privateOwnerResource){
		func(c *privateOwnerResource) { c.Enabled = false },
		func(c *privateOwnerResource) { c.OwnerID = guest.ID },
		func(c *privateOwnerResource) { c.Route = "old-static-name" },
		func(c *privateOwnerResource) { c.Purpose = "workbench_desktop_v1" },
		func(c *privateOwnerResource) { c.AllowInput = false },
	} {
		bad := cfg
		change(&bad)
		if s.preparePrivateOwner(f.page(f.sid), f.b, bad) != nil {
			t.Fatal("invalid resource enabled")
		}
	}
	if s.preparePrivateOwner(f.page(guestID), f.b, cfg) != nil {
		t.Fatal("guest got a request")
	}
	g := f.prepare(t)
	for _, change := range []func(*http.Request){
		func(r *http.Request) { r.PostForm.Del("confirm") },
		func(r *http.Request) { r.PostForm.Set("purpose", deviceidentity.OwnerShell) },
		func(r *http.Request) { r.PostForm.Set("input", "no") },
		func(r *http.Request) { r.PostForm.Add("input", "yes") },
		func(r *http.Request) { r.PostForm.Set("method", "other") },
		func(r *http.Request) { r.URL.RawQuery = "route=other" },
		func(r *http.Request) { r.Header.Set("Origin", "https://other.invalid") },
		func(r *http.Request) { r.Header.Set("Authorization", "Bearer fixture") },
		func(r *http.Request) { r.Header.Del("X-CWC-Owner-CSRF") },
		func(r *http.Request) { r.AddCookie(&http.Cookie{Name: sessionCookie, Value: f.sid}) },
		func(r *http.Request) { r.Method = "GET" },
	} {
		r := f.post(g, f.sid)
		change(r)
		if _, ok := g.confirmBrowser(r); ok {
			t.Fatal("invalid confirmation accepted")
		}
	}
	if _, ok := g.confirmBrowser(f.post(g, otherID)); ok {
		t.Fatal("second login accepted")
	}
	if g.confirmDevice(t.Context(), f.sign(t, g.challenge, f.token)) != nil {
		t.Fatal("device without browser")
	}
	r := f.post(g, f.sid)
	c, ok := g.confirmBrowser(r)
	if !ok {
		t.Fatal("owner confirmation")
	}
	if _, ok = g.confirmBrowser(r); ok {
		t.Fatal("replayed browser consent")
	}
	if _, err = f.d.ApproveOwnerChallenge(c, deviceidentity.OwnerDecision{Shown: c, Origin: f.ts.URL, Purpose: c.Purpose, AllowInput: true}, f.token); err == nil {
		t.Fatal("no local consent")
	}
	if g.confirmDevice(t.Context(), deviceidentity.OwnerProof{}) != nil {
		t.Fatal("browser alone")
	}
	wrong := c
	wrong.BrowserID = randomToken(24)
	if g.confirmDevice(t.Context(), f.sign(t, wrong, f.token)) != nil {
		t.Fatal("other browser proof")
	}
	s.mu.Lock()
	otherToken, _, _, err := s.issueTokensLocked("lease-test", cfg.OwnerID, s.absolute("/agent/"+cfg.Route), "agent:connect offline_access")
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if g.confirmDevice(t.Context(), f.sign(t, c, otherToken)) != nil {
		t.Fatal("approval from another OAuth link")
	}
	l := g.confirmDevice(t.Context(), f.sign(t, c, f.token))
	if l == nil {
		t.Fatal("owner + same signed device denied")
	}
	defer l.cancel()
	if _, _, ok = l.desktop(f.post(g, otherID)); ok {
		t.Fatal("opened from second login")
	}
	if _, ok = l.shell(r); ok {
		t.Fatal("desktop grant opened shell")
	}
	resource, lease, ok := l.desktop(r)
	if !ok || !resource.Enabled || resource.Route != cfg.Route || !lease.Allowed(lease.Scope) {
		t.Fatal("missing desktop lease")
	}
	if l.allows(r, ownerView) {
		t.Fatal("operation before consume")
	}
	var accepted atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if lease.Consume(lease.Scope) {
				accepted.Add(1)
			}
		})
	}
	wg.Wait()
	if accepted.Load() != 1 {
		t.Fatal("lease must be consumed exactly once")
	}
	if !l.allows(r, ownerView) || !l.allows(r, ownerInput) || !l.allows(r, ownerStop) || l.allows(r, ownerWrite) || l.allows(r, 255) ||
		l.allows(f.post(g, otherID), ownerView) || l.allows(f.post(g, guestID), ownerView) {
		t.Fatal("action scope")
	}
}

func TestPrivateOwnerShellModes(t *testing.T) {
	f := newOwnerLeaseFixture(t)
	f.cfg.Purpose = deviceidentity.OwnerShell
	for _, write := range []bool{false, true} {
		f.cfg.AllowInput = write
		l, r := f.accept(t)
		if _, _, ok := l.desktop(r); ok {
			t.Fatal("shell consent opened desktop")
		}
		sl, ok := l.shell(r)
		if !ok || sl.AllowWrite != write || !sl.OwnerActive() {
			t.Fatal("shell binding not preserved")
		}
		if _, ok := l.shell(r); ok {
			t.Fatal("shell reused")
		}
		if !l.allows(r, ownerRead) || !l.allows(r, ownerStop) || l.allows(r, ownerWrite) != write || l.allows(r, ownerResize) != write || l.allows(r, ownerView) {
			t.Fatal("shell action scope")
		}
		l.cancel()
		if sl.OwnerActive() || l.allows(r, ownerRead) {
			t.Fatal("owner revoke not immediate")
		}
		select {
		case <-sl.Lifetime.Done():
		default:
			t.Fatal("lifetime not linked")
		}
	}
}

func TestPrivateOwnerBindingRevocation(t *testing.T) {
	for _, mode := range []string{"public", "mutable-mode", "legacy", "expired-session", "stale-reauth", "recovery", "signed-out", "disabled-user", "disabled-device", "retired", "wrong-key", "unverified-client", "expired-token", "revoked-token", "disabled-agent", "kill", "persistence", "disconnected", "replaced", "no-authorizer"} {
		t.Run(mode, func(t *testing.T) {
			f := newOwnerLeaseFixture(t)
			s := f.s
			l, r := f.accept(t)
			_, lease, ok := l.desktop(r)
			if !ok || !lease.Consume(lease.Scope) || !l.allows(r, ownerView) {
				t.Fatal("positive control denied")
			}
			s.mu.Lock()
			key, credential := tokenKey(f.sid), tokenKey(f.token)
			session, token := s.sessions[key], s.access[credential]
			switch mode {
			case "public":
				s.cfg.Mode = ModePublic
			case "mutable-mode":
				s.cfg.ModeConfigured = false
			case "legacy":
				s.cfg.AllowLegacyUnboundAgents = true
			case "expired-session":
				session.Expires = time.Now().Unix() - 1
				s.sessions[key] = session
			case "stale-reauth":
				session.LastReauthAt = time.Now().Add(-16 * time.Minute).Unix()
				s.sessions[key] = session
			case "recovery":
				s.ephemeralSessions[key] = struct{}{}
			case "signed-out":
				delete(s.sessions, key)
			case "disabled-user":
				u := s.users[f.cfg.OwnerID]
				u.Disabled = true
				s.users[u.ID] = u
			case "disabled-device":
				s.disabledDevices[f.cfg.Route] = true
			case "retired":
				s.retiredDevices[f.cfg.Route] = true
			case "wrong-key":
				rec := s.deviceRecords[f.cfg.Route]
				rec.DevicePublicKey = ""
				s.deviceRecords[f.cfg.Route] = rec
			case "unverified-client":
				c := s.clients[token.ClientID]
				c.DeviceKeyVerified = false
				s.clients[c.ID] = c
			case "expired-token":
				token.Expires = time.Now().Unix() - 1
				s.access[credential] = token
			case "revoked-token":
				delete(s.access, credential)
			case "disabled-agent":
				s.agentEnabled = false
			case "kill":
				s.killSwitch = true
			case "persistence":
				s.persistenceFault = true
			}
			s.mu.Unlock()
			switch mode {
			case "disconnected":
				f.b.DisconnectDevice(f.cfg.Route)
			case "replaced":
				f.connect(t)
			case "no-authorizer":
				f.b.SetAgentConnectionAuthorizer(nil)
			}
			if mode == "revoked-token" || mode == "replaced" {
				select {
				case <-lease.Lifetime.Done():
				case <-time.After(2 * time.Second):
					t.Fatal("idle lease did not revoke")
				}
			}
			if l.allows(r, ownerView) || lease.Allowed(lease.Scope) {
				t.Fatal("obsolete binding remained usable")
			}
			select {
			case <-lease.Lifetime.Done():
			case <-time.After(time.Second):
				t.Fatal("lease lifetime not cancelled")
			}
		})
	}
}

func TestPrivateOwnerConsentBinding(t *testing.T) {
	f := newOwnerLeaseFixture(t)
	g := f.prepare(t)
	r := f.post(g, f.sid)
	c, ok := g.confirmBrowser(r)
	if !ok {
		t.Fatal("confirmation")
	}
	decision := deviceidentity.OwnerDecision{Approved: true, Shown: c, Origin: f.ts.URL, Purpose: f.cfg.Purpose, AllowInput: true}
	d, err := deviceidentity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ApproveOwnerChallenge(c, decision, f.token); err == nil {
		t.Fatal("another device approved")
	}
	for _, change := range []func(*deviceidentity.OwnerChallenge){
		func(c *deviceidentity.OwnerChallenge) { c.Purpose = deviceidentity.OwnerShell },
		func(c *deviceidentity.OwnerChallenge) { c.BrowserID = randomToken(24) },
		func(c *deviceidentity.OwnerChallenge) { c.GrantID = randomToken(24) },
		func(c *deviceidentity.OwnerChallenge) { c.AllowInput = false },
		func(c *deviceidentity.OwnerChallenge) { c.ConfirmBy = time.Now().Unix() - 1 },
		func(c *deviceidentity.OwnerChallenge) { c.Origin = "https://other.invalid" },
	} {
		bad := c
		change(&bad)
		if _, err := f.d.ApproveOwnerChallenge(bad, decision, f.token); err == nil {
			t.Fatal("changed terms approved")
		}
	}
	proof := f.sign(t, c, f.token)
	f.connect(t)
	if g.confirmDevice(t.Context(), proof) != nil {
		t.Fatal("approval followed a replacement link")
	}
}
