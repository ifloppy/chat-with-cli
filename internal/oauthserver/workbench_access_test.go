package oauthserver

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
)

func TestWorkbenchAccess(t *testing.T) {
	f := newControlFixture(t, false)
	s := f.server
	a := newWorkbenchAccess(s)
	identity, err := deviceidentity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	route := "id/" + identity.ID()
	key := deviceShareKey(route, f.guest.ID)
	s.mu.Lock()
	s.devices[route] = f.owner.ID
	rec := s.ensureDeviceRecordLocked(route, f.owner.ID)
	rec.DevicePublicKey = deviceidentity.EncodePublicKey(identity.PublicKey())
	s.deviceRecords[route] = rec
	share := s.deviceShares[deviceShareKey(controlTestRoute, f.guest.ID)]
	share.Route, share.ID, share.Permissions = route, randomToken(24), 0 // legacy full MCP
	s.deviceShares[key] = share
	s.mu.Unlock()
	connected := time.Now()
	generation := "first"
	statusCalls := 0
	var duringStatus func()
	s.SetDeviceStatusProvider(func() map[string]DeviceStatus {
		statusCalls++
		if duringStatus != nil {
			duringStatus()
		}
		return map[string]DeviceStatus{route: {Device: route, Online: true, ConnectedAt: connected, ConnectionID: generation}}
	})
	post := func(user User) *http.Request {
		token, err := s.createSession(user)
		if err != nil {
			t.Fatal(err)
		}
		csrf := a.csrfToken(tokenKey(token))
		body := url.Values{"csrf_token": {csrf}}
		r := httptest.NewRequest(http.MethodPost, s.absolute("/"), strings.NewReader(body.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", f.cfg.PublicURL)
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
		r.AddCookie(&http.Cookie{Name: workbenchCSRFCookie, Value: csrf})
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		return r
	}
	owner, guest, other, second := post(f.owner), post(f.guest), post(f.other), post(f.guest)
	denied := func(r *http.Request, target, id string, feature workbenchFeatures) {
		t.Helper()
		if _, ok := a.authorize(r, target, id, feature); ok {
			t.Fatal("unexpected workbench access")
		}
	}
	denied(guest, route, share.ID, workbenchTerminal)
	denied(owner, route, "", workbenchDesktop)
	if a.invite(guest, route, f.guest.ID, workbenchTerminal, time.Minute) != "" ||
		a.invite(owner, route, f.other.ID, workbenchTerminal, time.Minute) != "" ||
		a.invite(owner, route, f.guest.ID, 0, time.Minute) != "" ||
		a.invite(owner, route, f.guest.ID, 1, time.Minute) != "" ||
		a.invite(owner, route, f.guest.ID, 128, time.Minute) != "" ||
		a.invite(owner, route, f.guest.ID, workbenchTerminal, 2*time.Hour) != "" {
		t.Fatal("invalid invitation accepted")
	}
	const features = workbenchTerminal | workbenchDesktop
	id := a.invite(owner, route, f.guest.ID, features, time.Minute)
	if id == "" || a.accept(other, route, id, features) || a.accept(guest, route, id, workbenchDesktop) {
		t.Fatal("invitation identity or feature mismatch")
	}
	denied(guest, route, id, workbenchTerminal)
	if !a.accept(guest, route, id, features) || a.accept(second, route, id, features) {
		t.Fatal("invitation must be accepted exactly once")
	}
	denied(second, route, id, workbenchTerminal)
	denied(other, route, id, workbenchTerminal)
	denied(guest, controlTestRoute, id, workbenchTerminal)
	denied(guest, route, share.ID, workbenchTerminal)
	denied(guest, route, id, 1)
	denied(guest, route, id, features)
	bad := guest.Clone(guest.Context())
	bad.Header.Set("Origin", "https://other.example.test")
	denied(bad, route, id, workbenchTerminal)
	bad = guest.Clone(guest.Context())
	bad.Header.Add("Origin", f.cfg.PublicURL)
	denied(bad, route, id, workbenchTerminal)
	bad = guest.Clone(guest.Context())
	bad.PostForm.Add("csrf_token", "test-csrf")
	denied(bad, route, id, workbenchTerminal)
	bad = guest.Clone(guest.Context())
	bad.PostForm.Del("csrf_token")
	denied(bad, route, id, workbenchTerminal)
	bad = guest.Clone(guest.Context())
	bad.Header.Del("Cookie")
	denied(bad, route, id, workbenchTerminal)
	for _, name := range []string{sessionCookie, workbenchCSRFCookie} {
		bad = guest.Clone(guest.Context())
		cookie, _ := bad.Cookie(name)
		bad.AddCookie(cookie)
		denied(bad, route, id, workbenchTerminal)
	}
	// Matching form/cookie values alone are insufficient. Another login
	// (even of this same guest), a different Relay, or a nonce supplied by
	// the browser must not authorize the current login.
	for _, invalid := range []string{
		second.PostForm.Get("csrf_token"),
		newWorkbenchAccess(s).csrfToken(workbenchBrowserHandle(guest)),
		randomToken(32),
	} {
		bad = guest.Clone(guest.Context())
		sid, _ := guest.Cookie(sessionCookie)
		bad.Header.Del("Cookie")
		bad.AddCookie(sid)
		bad.AddCookie(&http.Cookie{Name: workbenchCSRFCookie, Value: invalid})
		bad.PostForm.Set("csrf_token", invalid)
		bad.Form.Set("csrf_token", invalid)
		denied(bad, route, id, workbenchTerminal)
	}
	if statusCalls != 0 {
		t.Fatal("invalid browser permissions reached the Agent status provider")
	}
	duringStatus = func() {
		s.mu.Lock()
		s.killSwitch = true
		s.mu.Unlock()
	}
	denied(guest, route, id, workbenchTerminal)
	duringStatus = nil
	s.mu.Lock()
	s.killSwitch = false
	s.mu.Unlock()
	p, ok := a.authorize(guest, route, id, workbenchTerminal)
	if !ok || !a.stillAllowed(p) {
		t.Fatal("explicitly accepted terminal grant denied")
	}
	if _, ok := a.authorize(guest, route, id, workbenchDesktop); !ok {
		t.Fatal("explicit desktop permission denied")
	}

	// Mutate independent pieces of live state while keeping the same permit.
	checkRevocation := func(name string, change func()) {
		t.Helper()
		s.mu.Lock()
		before := s.snapshotMutableStateLocked()
		change()
		s.mu.Unlock()
		if a.stillAllowed(p) {
			t.Errorf("%s: stale permit survived", name)
		}
		denied(guest, route, id, workbenchTerminal)
		s.mu.Lock()
		s.restoreMutableStateLocked(before)
		s.mu.Unlock()
	}
	checkRevocation("browser revoked", func() { delete(s.sessions, p.grant.acceptedBy) })
	checkRevocation("owner signed out", func() { delete(s.sessions, p.grant.issuer) })
	checkRevocation("browser expired", func() {
		rec := s.sessions[p.grant.acceptedBy]
		rec.Expires = time.Now().Unix()
		s.sessions[p.grant.acceptedBy] = rec
	})
	checkRevocation("disabled device", func() { s.disabledDevices[route] = true })
	checkRevocation("retired device", func() { s.retiredDevices[route] = true })
	checkRevocation("emergency stop", func() { s.killSwitch = true })
	checkRevocation("disabled recipient", func() {
		u := f.guest
		u.Disabled = true
		s.users[u.ID] = u
	})
	checkRevocation("share revoked", func() { s.removeShareLocked(key, share) })
	checkRevocation("share replaced", func() {
		replaced := share
		replaced.ID = randomToken(24)
		s.deviceShares[key] = replaced
	})
	checkRevocation("share expired", func() {
		expired := share
		expired.ExpiresAt = time.Now().Unix()
		s.deviceShares[key] = expired
	})
	generation = "replacement"
	if a.stillAllowed(p) {
		t.Fatal("same wall time but different connection inherited permit")
	}
	generation = "first"
	connected = connected.Add(time.Second)
	if a.stillAllowed(p) {
		t.Fatal("new Agent connection inherited permit")
	}
	connected = p.connectedAt
	if !a.stillAllowed(p) || a.revoke(other, route, f.guest.ID, id) ||
		!a.revoke(owner, route, f.guest.ID, id) || a.stillAllowed(p) {
		t.Fatal("workbench revocation did not respect ownership")
	}
	denied(guest, route, id, workbenchTerminal)
	self := a.invite(owner, route, f.owner.ID, workbenchDesktop, time.Minute)
	if !a.accept(owner, route, self, workbenchDesktop) {
		t.Fatal("owner could not accept an explicit grant")
	}
	denied(owner, route, self, workbenchTerminal)
	if _, ok := a.authorize(owner, route, self, workbenchDesktop); !ok {
		t.Fatal("explicit owner access denied")
	}
	s.mu.Lock()
	ownKey := deviceShareKey(route, f.owner.ID)
	g := a.grants[ownKey]
	g.expires = time.Now()
	a.grants[ownKey] = g
	s.mu.Unlock()
	denied(owner, route, self, workbenchDesktop)
	if s.deviceShares[key] != share || share.permissions() != shareAll {
		t.Fatal("workbench operations changed legacy MCP authority")
	}
}
