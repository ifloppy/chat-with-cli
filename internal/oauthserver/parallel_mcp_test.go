package oauthserver

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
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

// Six independent OAuth clients share one owner and a single authenticated
// device route. All six RPCs must reach a loopback WebSocket before any
// response is released. Reverse order exercises response correlation.
func TestMeteredConcurrentMCPThroughBroker(t *testing.T) {
	const count = 6
	f := newControlFixture(t, true)
	s := f.server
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
	srv := httptest.NewServer(mux)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http")+"/agent/"+controlTestRoute, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	for deadline := time.Now().Add(time.Second); len(b.Devices()) == 0 && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	type result struct {
		status int
		body   string
		bytes  int
	}
	results := [count]chan result{}
	dispatch := func(i int) {
		path := "/mcp"
		args := map[string]any{"device": controlTestRoute, "task_id": fmt.Sprintf("client-%d", i), "timeout_ms": 5000}
		if i%2 == 1 {
			path += "/" + controlTestRoute
			delete(args, "device")
		}
		client := fmt.Sprintf("parallel-%d", i)
		s.mu.Lock()
		s.clients[client] = Client{ID: client, Approved: true}
		token, _, _, e := s.issueTokensLocked(client, f.owner.ID, s.absolute(path), "mcp offline_access")
		s.mu.Unlock()
		if e != nil {
			t.Fatal(e)
		}
		data, _ := json.Marshal(args)
		body := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"task_wait","arguments":%s,"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"parallel-test","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}}}`, i+1, data)
		req := httptest.NewRequest(http.MethodPost, s.absolute(path), strings.NewReader(body)).WithContext(ctx)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Mcp-Protocol-Version", "2026-07-28")
		req.Header.Set("Mcp-Method", "tools/call")
		req.Header.Set("Mcp-Name", "task_wait")
		results[i] = make(chan result, 1)
		go func() {
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			results[i] <- result{rr.Code, rr.Body.String(), len(body) + rr.Body.Len()}
		}()
	}
	started := time.Now()
	var billed int64
	var ids [count]string
	for i := range count {
		dispatch(i)
		window, stop := context.WithTimeout(ctx, 2*time.Second)
		_, data, e := conn.Read(window)
		stop()
		if e != nil {
			t.Fatalf("only %d/%d calls reached the device before any reply (%v): %v", i, count, time.Since(started), e)
		}
		billed += int64(len(data))
		var req protocol.Request
		if json.Unmarshal(data, &req) != nil || req.Method != "task_wait" || !strings.Contains(string(req.Args), fmt.Sprintf("client-%d", i)) {
			t.Fatal("wrong request")
		}
		ids[i] = req.ID
	}
	t.Logf("%d independent sessions reached the same device before the first reply in %v", count, time.Since(started))
	for i := count - 1; i >= 0; i-- {
		marker := fmt.Sprintf("reply-for-client-%d", i)
		output, _ := json.Marshal(engine.ReadTaskOutput{Output: marker})
		data, _ := json.Marshal(protocol.Response{ID: ids[i], Result: output})
		billed += int64(len(data))
		if e := conn.Write(ctx, websocket.MessageText, data); e != nil {
			t.Fatal(e)
		}
		select {
		case res := <-results[i]:
			if res.status != 200 || !strings.Contains(res.body, marker) {
				t.Fatalf("wrong reply for %d: %d %q", i, res.status, res.body)
			}
			billed += int64(res.bytes)
		case <-ctx.Done():
			t.Fatal("response blocked behind unrelated RPC")
		}
	}
	s.mu.Lock()
	used := s.usage[f.owner.ID].UsedBytes
	s.mu.Unlock()
	if used != billed {
		t.Fatalf("charged %d, want exact HTTP+WS bytes %d", used, billed)
	}
	t.Logf("matched all reversed replies, charged exactly %d payload bytes", used)
}
