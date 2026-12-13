package oauthserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/agent"
	"github.com/ifloppy/chat-with-cli/internal/authzctx"
	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"github.com/ifloppy/chat-with-cli/internal/engine"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
	"github.com/ifloppy/chat-with-cli/internal/relay"
)

type workbenchLoopback struct {
	controlFixture
	pilot                           *workbenchPilot
	mux                             *http.ServeMux
	route, grantID                  string
	ownerPost, guestPost, otherPost *http.Request
	disconnect                      context.CancelFunc
}

// Real loopback WebSocket, device proof, quota and call guard. All accounts,
// signing material and browser sessions are disposable test fixtures.
func newWorkbenchLoopback(t *testing.T, handlers protocol.WorkbenchHandlers, features workbenchFeatures) *workbenchLoopback {
	t.Helper()
	f := &workbenchLoopback{controlFixture: newControlFixture(t, true)}
	s := f.server
	d, err := deviceidentity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	f.route = "id/" + d.ID()
	p := newWorkbenchPilot(s, features)
	b := relay.NewBroker()
	p.broker = b
	f.pilot = p
	mux := http.NewServeMux()
	f.mux = mux
	mux.Handle("GET /agent/id/{id}/challenge", s.AgentChallengeHandler())
	mux.Handle("/agent/id/{id}", s.ProtectScopedResource("agent:connect", b.AgentHandler()))
	ts := httptest.NewUnstartedServer(mux)
	t.Cleanup(ts.Close)
	base, err := url.Parse("http://" + ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.base = base
	s.cfg.PublicURL, f.cfg.PublicURL = base.String(), base.String()
	s.devices[f.route] = f.owner.ID
	rec := s.ensureDeviceRecordLocked(f.route, f.owner.ID)
	rec.DevicePublicKey = deviceidentity.EncodePublicKey(d.PublicKey())
	s.deviceRecords[f.route] = rec
	c := s.clients["control-client"]
	c.DeviceID, c.DevicePublicKey, c.DeviceKeyVerified = d.ID(), rec.DevicePublicKey, true
	s.clients["control-client"] = c
	share := s.deviceShares[deviceShareKey(controlTestRoute, f.guest.ID)]
	share.Route, share.ID, share.Permissions = f.route, randomToken(24), shareFileRead
	s.deviceShares[deviceShareKey(f.route, f.guest.ID)] = share
	token, _, _, err := s.issueTokensLocked("control-client", f.owner.ID, s.absolute("/agent/"+f.route), "agent:connect offline_access")
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	b.SetCallGuard(s.BeginDeviceCall)
	b.SetAgentConnectionAuthorizer(func(route, hash string) bool { return s.VerifyAgentConnection(hash, route) })
	b.SetTrafficObserver(s.RecordRelayTraffic)
	s.SetDeviceStatusProvider(func() map[string]DeviceStatus {
		items := make(map[string]DeviceStatus)
		for route, status := range b.DeviceStatuses() {
			items[route] = DeviceStatus(status)
		}
		return items
	})
	ts.Start()
	eng, err := engine.New(engine.Config{Roots: []string{t.TempDir()}, StateDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	a := agent.Client{URL: ts.URL, DeviceID: d.ID(), Identity: d, Token: token, Engine: eng, Workbench: handlers}
	ctx, cancel := context.WithCancel(t.Context())
	f.disconnect = cancel
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		b.DisconnectDevice(f.route)
		<-done
		eng.Close()
	})
	deadline := time.Now().Add(4 * time.Second)
	for method := range handlers {
		for !b.DeviceSupportsFeature(f.route, string(method)) {
			if time.Now().After(deadline) {
				t.Fatal("test device did not advertise workbench feature", method)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	post := func(u User) *http.Request {
		sid, err := s.createSession(u)
		if err != nil {
			t.Fatal(err)
		}
		csrf := p.access.csrfToken(tokenKey(sid))
		values := url.Values{"csrf_token": {csrf}}
		r := httptest.NewRequest(http.MethodPost, s.absolute("/account/workbench"), strings.NewReader(values.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", base.String())
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: sid})
		r.AddCookie(&http.Cookie{Name: workbenchCSRFCookie, Value: csrf})
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		return r
	}
	f.ownerPost, f.guestPost, f.otherPost = post(f.owner), post(f.guest), post(f.other)
	f.grantID = p.access.invite(f.ownerPost, f.route, f.guest.ID, features, time.Minute)
	if f.grantID == "" || !p.access.accept(f.guestPost, f.route, f.grantID, features) {
		t.Fatal("test invitation not accepted")
	}
	return f
}

func TestWorkbenchLoopbackDispatch(t *testing.T) {
	handler := func(ctx context.Context, data json.RawMessage) (json.RawMessage, error) {
		_, ok := protocol.WorkbenchScopeFrom(ctx)
		if !ok {
			return nil, context.Canceled
		}
		return data, nil
	}
	f := newWorkbenchLoopback(t, protocol.WorkbenchHandlers{protocol.WorkbenchTerminal: handler}, workbenchTerminal)
	p := f.pilot
	req := json.RawMessage("{\"test\":true}")
	permit, ok := p.access.authorize(f.guestPost, f.route, f.grantID, workbenchTerminal)
	if !ok {
		t.Fatal("terminal grant denied")
	}
	result, err := p.dispatchWorkbench(t.Context(), permit, req)
	if err != nil || string(result) != string(req) {
		t.Fatal("terminal dispatch failed", err)
	}
	if _, err := p.broker.Call(authzctx.WithUserID(t.Context(), f.owner.ID), f.route, string(protocol.WorkbenchTerminal), req); err == nil {
		t.Fatal("MCP entered a workbench method")
	}
	if !p.access.revoke(f.ownerPost, f.route, f.guest.ID, f.grantID) {
		t.Fatal("owner revoke failed")
	}
	if _, err := p.dispatchWorkbench(t.Context(), permit, req); err == nil {
		t.Fatal("old permit retained access")
	}
}
