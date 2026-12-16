package oauthserver

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/ifloppy/chat-with-cli/internal/authzctx"
	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
	"github.com/ifloppy/chat-with-cli/internal/relay"
)

func TestBrowserDeviceEndToEnd(t *testing.T) {
	f := newControlFixture(t, true)
	s := f.server
	identity, err := deviceidentity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	id := identity.ID()
	route := "id/" + id
	s.mu.Lock()
	s.devices[route] = f.owner.ID
	rec := s.ensureDeviceRecordLocked(route, f.owner.ID)
	rec.DevicePublicKey = deviceidentity.EncodePublicKey(identity.PublicKey())
	rec.DisplayName = "Browser test workstation"
	s.deviceRecords[route] = rec
	g := s.deviceShares[deviceShareKey(controlTestRoute, f.guest.ID)]
	g.Route = route
	g.ID = randomToken(24)
	g.Permissions = shareAll
	s.deviceShares[deviceShareKey(route, f.guest.ID)] = g
	s.mu.Unlock()

	b := relay.NewBroker()
	b.SetCallGuard(s.BeginDeviceCall)
	b.SetAgentConnectionAuthorizer(func(device, credential string) bool {
		return device == route && credential == relay.TokenFingerprint("loopback-agent")
	})
	b.SetTrafficObserver(s.RecordRelayTraffic)
	page := newBrowserDevicePage(s, b)
	mux := http.NewServeMux()
	mux.Handle("GET /agent/id/{id}", b.AgentHandler())
	mux.Handle("GET /account/device-tools/{id}", page)
	mux.Handle("POST /account/device-tools/{id}", page)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	client, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http")+"/agent/"+route, &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer loopback-agent"}}})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseNow()
	owner, err := s.createSession(f.owner)
	if err != nil {
		t.Fatal(err)
	}
	guest, err := s.createSession(f.guest)
	if err != nil {
		t.Fatal(err)
	}
	path := "/account/device-tools/" + id
	request := func(method, cookie, origin string, form url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, s.absolute(path), strings.NewReader(form.Encode())).WithContext(ctx)
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie})
		}
		res := httptest.NewRecorder()
		mux.ServeHTTP(res, r)
		return res
	}
	form := url.Values{"csrf_token": {page.csrf(tokenKey(owner))}, "action": {"resources"}}
	guestForm := url.Values{"csrf_token": {page.csrf(tokenKey(guest))}, "action": {"resources"}}
	if r := request(http.MethodGet, "", "", nil); r.Code != 404 {
		t.Fatalf("anonymous: %d", r.Code)
	}
	if r := request(http.MethodPost, guest, s.base.String(), guestForm); r.Code != 404 {
		t.Fatalf("full share inspected owner resource: %d", r.Code)
	}
	if r := request(http.MethodPost, owner, "https://other.invalid", form); r.Code != 403 {
		t.Fatalf("unexpected cross-origin response %d", r.Code)
	}
	if r := request(http.MethodPost, owner, s.base.String(), url.Values{"csrf_token": {"wrong"}, "action": {"resources"}}); r.Code != 403 {
		t.Fatalf("wrong CSRF: %d", r.Code)
	}
	if r := request(http.MethodGet, owner, "", nil); r.Code != 200 || !strings.Contains(r.Body.String(), "requires a connected Agent supporting") {
		t.Fatalf("legacy Agent page failed: %d", r.Code)
	}
	if r := request(http.MethodPost, owner, s.base.String(), form); r.Code != 409 {
		t.Fatalf("legacy Agent request: %d", r.Code)
	}

	hello, _ := json.Marshal(protocol.AgentCapabilities{Features: []string{protocol.FeatureRPCCancel, protocol.FeatureBrowserResources, protocol.FeatureBrowserFiles}})
	msg, _ := json.Marshal(protocol.Request{ID: protocol.NewID(), Method: "agent_hello", Args: hello})
	if err := client.Write(ctx, websocket.MessageText, msg); err != nil {
		t.Fatal(err)
	}
	for !b.DeviceSupportsFeature(route, protocol.FeatureBrowserFiles) && ctx.Err() == nil {
		time.Sleep(time.Millisecond)
	}
	if _, err := b.Call(authzctx.WithUserID(ctx, f.owner.ID), route, protocol.MethodBrowserFiles, nil); err == nil {
		t.Fatal("ordinary broker MCP call reached browser RPC")
	}
	if _, _, err := s.BeginDeviceCall(authzctx.WithUserID(ctx, f.owner.ID), route, protocol.MethodBrowserResources); err == nil {
		t.Fatal("owner without browser permit was accepted")
	}
	done := make(chan error, 1)
	go func() {
		for _, expected := range []string{protocol.MethodBrowserResources, protocol.MethodBrowserFiles, protocol.MethodBrowserFiles} {
			_, data, err := client.Read(ctx)
			if err != nil {
				done <- err
				return
			}
			var req protocol.Request
			if err := json.Unmarshal(data, &req); err != nil || req.Method != expected {
				done <- fmt.Errorf("wrong browser RPC: %s (%v)", req.Method, err)
				return
			}
			var result any
			if expected == protocol.MethodBrowserResources {
				pct := 25.5
				result = protocol.BrowserResourceSnapshot{CPUPercent: &pct, MemoryTotal: 2 << 30, MemoryAvailable: 1 << 30}
			} else {
				result = protocol.BrowserFilesSnapshot{Roots: []string{"/test-root"}, Entries: []protocol.BrowserFileEntry{{Name: "<b>fixture</b>"}, {Name: "contains <img src=x onerror=alert(1)>"}}}
			}
			if expected == protocol.MethodBrowserFiles {
				var in protocol.BrowserFilesQuery
				if json.Unmarshal(req.Args, &in) != nil || in.Root != 1 {
					done <- fmt.Errorf("wrong folder parameters")
					return
				}
				if in.Path == "revocation" {
					s.mu.Lock()
					delete(s.sessions, tokenKey(owner))
					s.mu.Unlock()
				}
			}
			raw, _ := json.Marshal(result)
			data, _ = json.Marshal(protocol.Response{ID: req.ID, Result: raw})
			if err := client.Write(ctx, websocket.MessageText, data); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	if r := request(http.MethodPost, owner, s.base.String(), form); r.Code != 200 || !strings.Contains(r.Body.String(), "25.5%") || r.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("resource result status=%d body=%s", r.Code, r.Body.String())
	}
	for k, v := range map[string]string{"action": "files", "root": "1", "path": ""} {
		form.Set(k, v)
	}
	if r := request(http.MethodPost, owner, s.base.String(), form); r.Code != 200 || !strings.Contains(r.Body.String(), "contains &lt;img") || strings.Contains(r.Body.String(), "contains <img") {
		t.Fatalf("unsafe folder output status=%d", r.Code)
	}
	form.Set("path", "revocation")
	if r := request(http.MethodPost, owner, s.base.String(), form); r.Code != 404 || strings.Contains(r.Body.String(), "fixture") {
		t.Fatalf("in-flight revocation exposed folder status=%d", r.Code)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	billed := s.usage[f.owner.ID].UsedBytes
	s.mu.Unlock()
	if billed <= 0 {
		t.Fatal("browser RPC bypassed relay traffic accounting")
	}
}
