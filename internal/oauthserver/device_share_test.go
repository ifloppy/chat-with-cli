package oauthserver

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestDeviceShareConsentIsolationExpiryAndPersistence(t *testing.T) {
	cfg := Config{PublicURL: "http://127.0.0.1:19813", StateDir: t.TempDir(), Mode: ModePublic}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.Close() }()
	const password = "share-test-password-12345"
	const route = "id/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const otherRoute = "id/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	s.mu.Lock()
	alice, err := s.createUserLocked("share-alice", password, true)
	if err != nil {
		s.mu.Unlock()
		t.Fatal(err)
	}
	bob, err := s.createUserLocked("share-bob", password)
	if err != nil {
		s.mu.Unlock()
		t.Fatal(err)
	}
	eve, err := s.createUserLocked("share-eve", password)
	if err != nil {
		s.mu.Unlock()
		t.Fatal(err)
	}
	for _, r := range []string{route, otherRoute} {
		s.devices[r] = alice.ID
		rec := s.ensureDeviceRecordLocked(r, alice.ID)
		rec.DisplayName = r
		s.deviceRecords[r] = rec
	}
	s.clients["share-client"] = Client{ID: "share-client", Name: "Share test", Approved: true}
	accountToken, _, _, err := s.issueTokensLocked("share-client", bob.ID, s.absolute("/mcp"), "mcp offline_access")
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	s.RegisterRoutes(mux)
	session := func(u User) string {
		t.Helper()
		v, e := s.createSession(u)
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	aliceSession, bobSession, eveSession := session(alice), session(bob), session(eve)
	get := func(token string) (string, *http.Cookie) {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, s.absolute("/account"), nil)
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		for _, c := range w.Result().Cookies() {
			if c.Name == accountCSRFCookie {
				return w.Body.String(), c
			}
		}
		t.Fatal("missing account CSRF cookie")
		return "", nil
	}
	post := func(token string, form url.Values, want int) {
		t.Helper()
		_, csrf := get(token)
		form.Set("csrf_token", csrf.Value)
		r := httptest.NewRequest(http.MethodPost, s.absolute("/account/action"), strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
		r.AddCookie(csrf)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s: status=%d want=%d body=%s", form.Get("action"), w.Code, want, w.Body.String())
		}
	}
	invite := func(token, recipient, hours, pwd string, want int) {
		post(token, url.Values{"action": {"invite-device-share"}, "target": {route}, "value": {recipient}, "duration_hours": {hours}, "password": {pwd}, "permission_profile": {"read-only"}}, want)
	}
	currentShare := func() deviceShare {
		t.Helper()
		s.mu.Lock()
		defer s.mu.Unlock()
		g, ok := s.deviceShares[deviceShareKey(route, bob.ID)]
		if !ok {
			t.Fatal("missing share")
		}
		return g
	}
	action := func(token, a, id string, want int) { post(token, url.Values{"action": {a}, "target": {id}}, want) }
	invite(aliceSession, bob.Username, "1", "wrong-password", http.StatusUnauthorized)
	invite(eveSession, bob.Username, "1", password, http.StatusBadRequest)
	invite(aliceSession, bob.Username, "1", password, http.StatusSeeOther)
	pending := currentShare()
	if pending.Permissions != shareFileRead|shareScreenRead {
		t.Fatal("invitation did not retain selected permission profile")
	}
	if !pending.pending() {
		t.Fatal("share was activated without consent")
	}
	if _, ok := s.ResolveOwnedMCPDevice(bob.ID, route); ok {
		t.Fatal("pending share was routable")
	}
	if len(s.OwnedMCPDevices(bob.ID)) != 0 {
		t.Fatal("pending share leaked into device list")
	}
	body, _ := get(bobSession)
	if !strings.Contains(body, "Accept invitation") || !strings.Contains(body, alice.Username) || !strings.Contains(body, pending.ID) {
		t.Fatal("recipient page did not render invitation")
	}
	body, _ = get(eveSession)
	if strings.Contains(body, pending.ID) {
		t.Fatal("unrelated account saw invitation")
	}
	action(eveSession, "accept-device-share", pending.ID, http.StatusBadRequest)
	action(aliceSession, "accept-device-share", pending.ID, http.StatusBadRequest)
	action(bobSession, "accept-device-share", pending.ID, http.StatusSeeOther)
	accepted := currentShare()
	if accepted.pending() || accepted.ExpiresAt != accepted.AcceptedAt+3600 {
		t.Fatal("expiry not calculated from acceptance")
	}
	if got, ok := s.ResolveOwnedMCPDevice(bob.ID, route); !ok || got != route {
		t.Fatal("accepted share not routable")
	}
	if _, ok := s.ResolveOwnedMCPDevice(bob.ID, otherRoute); ok {
		t.Fatal("other owner device leaked")
	}
	if _, ok := s.ResolveOwnedMCPDevice(eve.ID, route); ok {
		t.Fatal("unrelated user gained access")
	}
	list := s.OwnedMCPDevices(bob.ID)
	if len(list) != 1 || !list[0].Shared || list[0].Owner != alice.Username {
		t.Fatalf("shared inventory: %#v", list)
	}
	s.mu.Lock()
	if s.deviceAccessLocked(bob.ID, route, "agent:connect", time.Now()) {
		s.mu.Unlock()
		t.Fatal("recipient gained Agent authority")
	}
	if err = s.authorizeResourceLocked(bob.ID, "share-client", s.absolute("/mcp/"+route)); err != nil {
		s.mu.Unlock()
		t.Fatal(err)
	}
	access, refresh, _, err := s.issueTokensLocked("share-client", bob.ID, s.absolute("/mcp/"+route), "mcp offline_access")
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if !s.VerifyAccess(access, s.absolute("/mcp/"+route)) {
		t.Fatal("device-pinned grant unusable")
	}
	post(bobSession, url.Values{"action": {"rename-device"}, "target": {route}, "value": {"stolen"}}, http.StatusBadRequest)
	invite(bobSession, eve.Username, "0", password, http.StatusBadRequest)
	// Admin owner and authorized-user filters can be combined with device search.
	data := s.adminData(alice, parseAdminQuery(url.Values{"section": {"devices"}, "owner": {"share-alice"}, "user": {"share-bob"}, "q": {"aaaaaaaa"}}))
	if data.Pager.Total != 1 || len(data.Devices) != 1 || data.Devices[0].Route != route || len(data.Devices[0].SharedUsers) != 1 {
		t.Fatalf("admin user filtering: %+v", data.Pager)
	}
	data = s.adminData(alice, parseAdminQuery(url.Values{"section": {"shares"}, "owner": {"share-alice"}, "user": {"share-bob"}, "filter": {"accepted"}}))
	if data.Pager.Total != 1 || len(data.Shares) != 1 || data.Shares[0].ID != accepted.ID {
		t.Fatal("admin share list not filtered")
	}
	// Simulate timed expiry without sleeping, and verify all authorization paths.
	s.mu.Lock()
	g := s.deviceShares[deviceShareKey(route, bob.ID)]
	g.CreatedAt -= 7200
	g.InviteExpires -= 7200
	g.AcceptedAt -= 7200
	g.ExpiresAt -= 7200
	s.deviceShares[deviceShareKey(route, bob.ID)] = g
	s.mu.Unlock()
	if s.VerifyAccess(access, s.absolute("/mcp/"+route)) {
		t.Fatal("expired device token still valid")
	}
	if _, ok := s.ResolveOwnedMCPDevice(bob.ID, route); ok {
		t.Fatal("expired share still routable")
	}
	invite(aliceSession, bob.Username, "0", password, http.StatusSeeOther)
	forever := currentShare()
	if forever.ID == pending.ID {
		t.Fatal("invitation ID reused")
	}
	action(bobSession, "accept-device-share", pending.ID, http.StatusBadRequest)
	action(bobSession, "accept-device-share", forever.ID, http.StatusSeeOther)
	forever = currentShare()
	if forever.ExpiresAt != 0 {
		t.Fatal("permanent share has expiry")
	}
	if s.VerifyAccess(access, s.absolute("/mcp/"+route)) {
		t.Fatal("old pinned token resurrected after new grant")
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	mux = http.NewServeMux()
	s.RegisterRoutes(mux)
	if _, ok := s.ResolveOwnedMCPDevice(bob.ID, route); !ok {
		t.Fatal("permanent share lost on restart")
	}
	if !s.VerifyAccess(accountToken, s.absolute("/mcp")) {
		t.Fatal("account token lost")
	}
	s.mu.Lock()
	access2, refresh2, _, err := s.issueTokensLocked("share-client", bob.ID, s.absolute("/mcp/"+route), "mcp offline_access")
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	action(aliceSession, "revoke-device-share", forever.ID, http.StatusSeeOther)
	if _, ok := s.ResolveOwnedMCPDevice(bob.ID, route); ok || s.VerifyAccess(access2, s.absolute("/mcp/"+route)) {
		t.Fatal("revocation left access")
	}
	s.mu.Lock()
	_, oldRefresh := s.refresh[tokenKey(refresh)]
	_, newRefresh := s.refresh[tokenKey(refresh2)]
	s.mu.Unlock()
	if oldRefresh || newRefresh {
		t.Fatal("revocation left refresh credentials")
	}
	if !s.VerifyAccess(accountToken, s.absolute("/mcp")) {
		t.Fatal("revocation invalidated unrelated account grant")
	}
	if owner, ok := s.DeviceOwner(route); !ok || owner.ID != alice.ID {
		t.Fatal("ownership changed")
	}
}
