package oauthserver

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/ifloppy/chat-with-cli/internal/authzctx"
	"github.com/ifloppy/chat-with-cli/internal/engine"
	"github.com/ifloppy/chat-with-cli/internal/mcpserver"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
	"github.com/ifloppy/chat-with-cli/internal/relay"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type integrationAccountCaller struct {
	s    *Server
	b    *relay.Broker
	user string
}

func (c integrationAccountCaller) Call(context.Context, string, json.RawMessage) (json.RawMessage, error) {
	return nil, errors.New("device required")
}
func (c integrationAccountCaller) Devices(context.Context) ([]mcpserver.AccountDevice, error) {
	return nil, nil
}
func (c integrationAccountCaller) CallDevice(ctx context.Context, selector, method string, raw json.RawMessage) (json.RawMessage, error) {
	route, ok := c.s.ResolveOwnedMCPDevice(c.user, selector)
	if !ok {
		return nil, errors.New("device unavailable")
	}
	return c.b.Call(ctx, route, method, raw)
}
func TestSharedPoliciesThroughRealMCPHTTPAndBroker(t *testing.T) {
	f := newControlFixture(t, true)
	s := f.server
	s.mu.Lock()
	key := deviceShareKey(controlTestRoute, f.guest.ID)
	g := s.deviceShares[key]
	g.Permissions = shareFileRead
	s.deviceShares[key] = g
	a, _, _, err := s.issueTokensLocked("control-client", f.guest.ID, s.absolute("/mcp"), "mcp offline_access")
	if err != nil {
		s.mu.Unlock()
		t.Fatal(err)
	}
	p, _, _, err := s.issueTokensLocked("control-client", f.guest.ID, s.absolute("/mcp/"+controlTestRoute), "mcp offline_access")
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	b := relay.NewBroker()
	b.SetCallGuard(s.BeginDeviceCall)
	b.SetTrafficObserver(s.RecordRelayTraffic)
	mux := http.NewServeMux()
	mux.Handle("/agent/id/{id}", b.AgentHandler())
	opts := &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true}
	mux.Handle("/mcp", s.ProtectScopedResource("mcp", mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		user, _ := authzctx.UserID(r.Context())
		return mcpserver.New(integrationAccountCaller{s, b, user})
	}, opts)))
	mux.Handle("/mcp/id/{id}", s.ProtectScopedResource("mcp", mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		return mcpserver.New(relay.RemoteCaller{Broker: b, Device: "id/" + r.PathValue("id")})
	}, opts)))
	httpServer := httptest.NewServer(mux)
	defer httpServer.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(httpServer.URL, "http")+"/agent/"+controlTestRoute, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	deadline := time.Now().Add(time.Second)
	for len(b.Devices()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if len(b.Devices()) != 1 {
		t.Fatal("fixture Agent did not connect")
	}
	var count atomic.Int32
	agentDone := make(chan error, 1)
	go func() {
		for {
			_, data, e := conn.Read(ctx)
			if e != nil {
				agentDone <- e
				return
			}
			var req protocol.Request
			if e = json.Unmarshal(data, &req); e != nil {
				agentDone <- e
				return
			}
			count.Add(1)
			if req.Method != "system_info" {
				agentDone <- errors.New("denied tool reached Agent")
				return
			}
			result, _ := json.Marshal(engine.SystemInfoOutput{Hostname: "policy-fixture", Roots: []string{"/tmp"}})
			reply, _ := json.Marshal(protocol.Response{ID: req.ID, Result: result})
			if e = conn.Write(ctx, websocket.MessageText, reply); e != nil {
				agentDone <- e
				return
			}
		}
	}()
	invoke := func(path, token, method, args string, wantError bool) {
		t.Helper()
		body := `{"jsonrpc":"2.0","id":"test","method":"tools/call","params":{"name":` + string(mustJSON(method)) + `,"arguments":` + args + `,"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"policy-test","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}}}`
		r := httptest.NewRequest(http.MethodPost, s.absolute(path), strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
		r.Header.Set("Mcp-Protocol-Version", "2026-07-28")
		r.Header.Set("Mcp-Method", "tools/call")
		r.Header.Set("Mcp-Name", method)
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, r)
		if rr.Code != 200 {
			t.Fatalf("%s HTTP %d: %s", method, rr.Code, rr.Body.String())
		}
		if wantError {
			if !strings.Contains(rr.Body.String(), "permission denied") {
				t.Fatalf("expected policy denial: %s", rr.Body.String())
			}
		} else if !strings.Contains(rr.Body.String(), "policy-fixture") {
			t.Fatalf("expected Agent reply: %s", rr.Body.String())
		}
	}
	invoke("/mcp", a, "system_info", `{"device":"`+controlTestRoute+`"}`, false)
	s.OwnedMCPDevices(f.guest.ID)
	s.mu.Lock()
	if err := s.setAccountAliasLocked(f.guest.ID, controlTestRoute, "laptop"); err != nil {
		s.mu.Unlock()
		t.Fatal(err)
	}
	s.mu.Unlock()
	invoke("/mcp", a, "system_info", `{"device":"d/1"}`, false)
	invoke("/mcp", a, "system_info", `{"device":"alias/laptop"}`, false)
	s.mu.Lock()
	s.disabledDevices[controlOtherRoute] = true
	s.mu.Unlock()
	invoke("/mcp", a, "system_info", `{}`, false)
	s.mu.Lock()
	s.disabledDevices[controlOtherRoute] = false
	s.mu.Unlock()
	invoke("/mcp/"+controlTestRoute, p, "system_info", `{}`, false)
	invoke("/mcp", a, "task_start", `{"device":"`+controlTestRoute+`","command":"echo denied"}`, true)
	invoke("/mcp/"+controlTestRoute, p, "task_start", `{"command":"echo denied"}`, true)
	if count.Load() != 5 {
		t.Fatalf("forwarded %d calls", count.Load())
	}
	s.mu.Lock()
	owner, guest := s.usage[f.owner.ID], s.usage[f.guest.ID]
	s.mu.Unlock()
	if owner.UsedBytes <= 0 || guest.UsedBytes != 0 {
		t.Fatalf("owner=%+v guest=%+v", owner, guest)
	}
	conn.CloseNow()
	select {
	case <-agentDone:
	case <-time.After(time.Second):
		t.Fatal("fixture agent did not stop")
	}
}
func mustJSON(s string) []byte { v, _ := json.Marshal(s); return v }
