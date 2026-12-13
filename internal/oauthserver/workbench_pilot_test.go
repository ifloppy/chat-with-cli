package oauthserver

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
)

func TestWorkbenchPilotGrantRoutes(t *testing.T) {
	f := newControlFixture(t, false)
	s := f.server
	d, err := deviceidentity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	route := "id/" + d.ID()
	s.mu.Lock()
	s.devices[route] = f.owner.ID
	rec := s.ensureDeviceRecordLocked(route, f.owner.ID)
	rec.DevicePublicKey = deviceidentity.EncodePublicKey(d.PublicKey())
	s.deviceRecords[route] = rec
	share := s.deviceShares[deviceShareKey(controlTestRoute, f.guest.ID)]
	share.Route, share.ID = route, randomToken(24)
	s.deviceShares[deviceShareKey(route, f.guest.ID)] = share
	s.mu.Unlock()

	makeSession := func(u User) string {
		t.Helper()
		value, err := s.createSession(u)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	owner, guest, other := makeSession(f.owner), makeSession(f.guest), makeSession(f.other)
	p := newWorkbenchPilot(s, workbenchTerminal)
	base := s.base.Scheme + "://" + s.base.Host
	request := func(mux *http.ServeMux, method, path, session, origin string, fields url.Values) *httptest.ResponseRecorder {
		t.Helper()
		if method == "POST" {
			fields.Set("csrf_token", p.access.csrfToken(tokenKey(session)))
		}
		r := httptest.NewRequest(method, base+path, strings.NewReader(fields.Encode()))
		if session != "" {
			r.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
		}
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if method == "POST" {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.AddCookie(&http.Cookie{Name: workbenchCSRFCookie, Value: fields.Get("csrf_token")})
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	const page = "/account/workbench"
	const action = "/account/workbench/grants"
	normal := http.NewServeMux()
	s.RegisterRoutes(normal)
	newWorkbenchPilot(s, 0).registerGrantRoutes(normal)
	if w := request(normal, "GET", page, owner, "", nil); w.Code != http.StatusNotFound {
		t.Fatalf("default workbench status %d", w.Code)
	}
	mux := http.NewServeMux()
	p.registerGrantRoutes(mux)
	if w := request(mux, "GET", page, "", "", nil); w.Code != http.StatusForbidden {
		t.Fatalf("anonymous status %d", w.Code)
	}
	if w := request(mux, "GET", page, owner, "", nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Issue invitation") || strings.Contains(w.Body.String(), "Dedicated desktop") {
		t.Fatalf("owner dashboard status %d or wrong feature choices", w.Code)
	}

	first := request(mux, "GET", page, owner, "", nil).Result().Cookies()
	second := request(mux, "GET", page, owner, "", nil).Result().Cookies()
	if len(first) != 1 || len(second) != 1 || first[0].Name != workbenchCSRFCookie ||
		first[0].Path != page || !first[0].HttpOnly || first[0].SameSite != http.SameSiteStrictMode ||
		first[0].Secure != (s.base.Scheme == "https") || first[0].Value == "" ||
		first[0].Value != second[0].Value || first[0].Value != p.access.csrfToken(tokenKey(owner)) {
		t.Fatal("workbench CSRF cookie changed between tabs or escaped its path")
	}

	invite := url.Values{"action": {"invite"}, "route": {route}, "recipient": {f.guest.ID}, "feature": {"terminal"}, "duration": {"15"}}
	if w := request(mux, "POST", action, owner, "https://other.example.test", invite); w.Code != http.StatusForbidden {
		t.Fatal("cross-origin write accepted")
	}
	if w := request(mux, "POST", action, guest, base, invite); w.Code != http.StatusForbidden {
		t.Fatal("guest issued owner invitation")
	}
	invite["feature"] = []string{"terminal", "preview"}
	if w := request(mux, "POST", action, owner, base, invite); w.Code != http.StatusForbidden {
		t.Fatal("unsupported feature was accepted")
	}
	invite["feature"] = []string{"terminal"}
	if w := request(mux, "POST", action, owner, base, invite); w.Code != http.StatusSeeOther {
		t.Fatalf("invite status %d", w.Code)
	}
	s.mu.Lock()
	g := p.access.grants[deviceShareKey(route, f.guest.ID)]
	s.mu.Unlock()
	if g.id == "" || g.features != workbenchTerminal {
		t.Fatal("incorrect grant stored")
	}
	if w := request(mux, "GET", page, other, "", nil); strings.Contains(w.Body.String(), g.id) {
		t.Fatal("unrelated account can see grant")
	}
	if w := request(mux, "GET", page, guest, "", nil); !strings.Contains(w.Body.String(), "Accept these features") || !strings.Contains(w.Body.String(), g.id) {
		t.Fatal("guest invitation absent")
	}

	accept := url.Values{"action": {"accept"}, "route": {route}, "grant_id": {g.id}, "feature": {"terminal"}}
	if w := request(mux, "POST", action, other, base, accept); w.Code != http.StatusForbidden {
		t.Fatal("unrelated account accepted grant")
	}
	if w := request(mux, "POST", action, guest, base, accept); w.Code != http.StatusSeeOther {
		t.Fatalf("accept status %d", w.Code)
	}
	if w := request(mux, "GET", page, guest, "", nil); !strings.Contains(w.Body.String(), "/account/workbench/terminal/open") {
		t.Fatal("accepted terminal entry absent")
	}
	if w := request(mux, "GET", page, makeSession(f.guest), "", nil); strings.Contains(w.Body.String(), "/account/workbench/terminal/open") {
		t.Fatal("entry unexpectedly followed account into other browser session")
	}

	revoke := url.Values{"action": {"revoke"}, "route": {route}, "grant_id": {g.id}, "recipient": {f.guest.ID}}
	if w := request(mux, "POST", action, owner, base, revoke); w.Code != http.StatusSeeOther {
		t.Fatalf("revoke status %d", w.Code)
	}
	if w := request(mux, "GET", page, guest, "", nil); strings.Contains(w.Body.String(), g.id) {
		t.Fatal("removed grant remains visible")
	}
}
