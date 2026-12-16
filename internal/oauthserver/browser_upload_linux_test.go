//go:build linux

package oauthserver

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"github.com/ifloppy/chat-with-cli/internal/engine"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
	"github.com/ifloppy/chat-with-cli/internal/relay"
)

func TestBrowserUploadHTTPAndDevice(t *testing.T) {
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
	d := s.ensureDeviceRecordLocked(route, f.owner.ID)
	d.DevicePublicKey = deviceidentity.EncodePublicKey(identity.PublicKey())
	d.DisplayName = "Disposable upload device"
	s.deviceRecords[route] = d
	g := s.deviceShares[deviceShareKey(controlTestRoute, f.guest.ID)]
	g.Route = route
	g.ID = randomToken(24)
	g.Permissions = shareAll
	s.deviceShares[deviceShareKey(route, f.guest.ID)] = g
	s.mu.Unlock()
	owner, err := s.createSession(f.owner)
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.createSession(f.owner)
	if err != nil {
		t.Fatal(err)
	}
	guest, err := s.createSession(f.guest)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "pictures"), 0700); err != nil {
		t.Fatal(err)
	}
	eng, err := engine.New(engine.Config{Roots: []string{root}, StateDir: t.TempDir(), AllowFileWrite: true, AllowBrowserFiles: true, AllowBrowserUploads: true})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	b := relay.NewBroker()
	b.SetCallGuard(s.BeginDeviceCall)
	b.SetAgentConnectionAuthorizer(func(device, credential string) bool {
		return device == route && credential == relay.TokenFingerprint("upload-fixture-agent")
	})
	b.SetTrafficObserver(s.RecordRelayTraffic)
	mux := http.NewServeMux()
	s.RegisterRoutes(mux)
	p := newBrowserDevicePage(s, b)
	p.register(mux)
	mux.Handle("GET /agent/id/{id}", b.AgentHandler())
	srv := httptest.NewUnstartedServer(SecurityHeaders(mux))
	defer srv.Close()
	s.base.Scheme, s.base.Host = "https", srv.Listener.Addr().String()
	srv.StartTLS()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	engineConn := eng.BrowserUploadContext(ctx)
	client, _, err := websocket.Dial(ctx, "wss"+strings.TrimPrefix(srv.URL, "https")+"/agent/"+route, &websocket.DialOptions{HTTPClient: srv.Client(), HTTPHeader: http.Header{"Authorization": {"Bearer upload-fixture-agent"}}})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseNow()
	client.SetReadLimit(32 << 20) // Match the real Agent's WebSocket limit.
	hello := func(features ...string) {
		t.Helper()
		raw, _ := json.Marshal(protocol.AgentCapabilities{Features: features})
		data, _ := json.Marshal(protocol.Request{ID: protocol.NewID(), Method: "agent_hello", Args: raw})
		if err := client.Write(ctx, websocket.MessageText, data); err != nil {
			t.Fatal(err)
		}
	}
	hello(protocol.FeatureBrowserFiles)
	for !b.DeviceSupportsFeature(route, protocol.FeatureBrowserFiles) && ctx.Err() == nil {
		time.Sleep(time.Millisecond)
	}
	path := "/account/device-tools/" + id + "/upload"
	call := func(cookie, origin, csrf, phase, id string, offset int, body []byte) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, s.absolute(path), bytes.NewReader(body)).WithContext(ctx)
		r.Header.Set("Origin", origin)
		r.Header.Set("X-CWC-CSRF-Token", csrf)
		r.Header.Set("X-CWC-Upload-Phase", phase)
		if id != "" {
			r.Header.Set("X-CWC-Upload-ID", id)
		}
		if phase == "begin" {
			r.Header.Set("Content-Type", "application/json")
		}
		if phase == "chunk" {
			r.Header.Set("Content-Type", "application/octet-stream")
			r.Header.Set("X-CWC-Upload-Offset", fmt.Sprint(offset))
		}
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie})
		}
		out := httptest.NewRecorder()
		mux.ServeHTTP(out, r)
		return out
	}
	begin := func(cookie, name string, n int) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(webUploadStart{1, "pictures", name, int64(n)})
		return call(cookie, srv.URL, p.csrf(tokenKey(cookie)), "begin", "", 0, raw)
	}
	if r := begin(owner, "old.bin", 1); r.Code != 409 {
		t.Fatalf("old agent upload status=%d", r.Code)
	}
	hello(protocol.FeatureBrowserFiles, protocol.FeatureBrowserResources, protocol.FeatureBrowserUpload)
	for !b.DeviceSupportsFeature(route, protocol.FeatureBrowserUpload) && ctx.Err() == nil {
		time.Sleep(time.Millisecond)
	}
	agentDone := make(chan struct{})
	go func() {
		defer close(agentDone)
		for {
			_, data, err := client.Read(ctx)
			if err != nil {
				return
			}
			var req protocol.Request
			if json.Unmarshal(data, &req) != nil || req.Method == protocol.MethodRPCCancel {
				continue
			}
			value, err := eng.Invoke(engineConn, req.Method, req.Args)
			reply := protocol.Response{ID: req.ID}
			if err != nil {
				reply.Error = err.Error()
			} else {
				reply.Result, _ = json.Marshal(value)
			}
			data, _ = json.Marshal(reply)
			if client.Write(ctx, websocket.MessageText, data) != nil {
				return
			}
		}
	}()
	defer func() { cancel(); <-agentDone }()
	if r := begin(guest, "guest.bin", 0); r.Code != 404 {
		t.Fatalf("shared guest status=%d", r.Code)
	}
	if r := begin("", "anonymous.bin", 0); r.Code != 404 {
		t.Fatalf("anonymous status=%d", r.Code)
	}
	if r := call(owner, "https://wrong.invalid", p.csrf(tokenKey(owner)), "begin", "", 0, []byte("{}")); r.Code != 403 {
		t.Fatalf("cross origin status=%d", r.Code)
	}
	if r := call(owner, srv.URL, "wrong", "begin", "", 0, []byte("{}")); r.Code != 403 {
		t.Fatalf("CSRF status=%d", r.Code)
	}
	if r := begin(owner, "too-large.bin", protocol.MaxBrowserUploadBytes+1); r.Code != 400 {
		t.Fatalf("large request status=%d", r.Code)
	}
	beginID := func(cookie, name string, n int) string {
		t.Helper()
		r := begin(cookie, name, n)
		if r.Code != http.StatusCreated {
			t.Fatalf("begin status=%d: %s", r.Code, r.Body.String())
		}
		var data struct {
			ID string `json:"upload_id"`
		}
		if json.Unmarshal(r.Body.Bytes(), &data) != nil || data.ID == "" {
			t.Fatal("missing upload ID")
		}
		return data.ID
	}
	send := func(cookie, phase, id string, offset int, data []byte) *httptest.ResponseRecorder {
		return call(cookie, srv.URL, p.csrf(tokenKey(cookie)), phase, id, offset, data)
	}
	job := beginID(owner, "wrong-session.bin", 2)
	if r := send(second, "chunk", job, 0, []byte("ab")); r.Code != 404 {
		t.Fatalf("another session status=%d", r.Code)
	}
	if r := send(owner, "chunk", job, 0, []byte("oversize")); r.Code != 413 {
		t.Fatalf("oversize chunk status=%d", r.Code)
	}
	if r := send(owner, "commit", job, 0, nil); r.Code != 409 {
		t.Fatalf("short file commit status=%d", r.Code)
	}
	if r := send(owner, "cancel", job, 0, nil); r.Code != 200 {
		t.Fatalf("cancel status=%d", r.Code)
	}
	if _, err := os.Stat(filepath.Join(root, "pictures", "wrong-session.bin")); !os.IsNotExist(err) {
		t.Fatal("cancelled file exists")
	}
	job = beginID(second, "revoked.bin", 2)
	if r := send(second, "chunk", job, 0, []byte("ab")); r.Code != 200 {
		t.Fatalf("did not stage: %d", r.Code)
	}
	s.mu.Lock()
	delete(s.sessions, tokenKey(second))
	s.mu.Unlock()
	if r := send(second, "commit", job, 0, nil); r.Code != 404 {
		t.Fatalf("revoked session status=%d", r.Code)
	}
	if _, err := os.Stat(filepath.Join(root, "pictures", "revoked.bin")); !os.IsNotExist(err) {
		t.Fatal("revoked file exists")
	}
	payload := bytes.Repeat([]byte{0, 99, 0xff, 0xaf, 0x0d}, 133000)
	if os.Getenv("CWC_BROWSER_UPLOAD_TEST") == "1" {
		cmd := exec.CommandContext(ctx, "python3", "../../scripts/test-upload-browser.py")
		cmd.Env = append(os.Environ(), "CWC_UPLOAD_URL="+srv.URL, "CWC_UPLOAD_ID="+id, "CWC_UPLOAD_COOKIE="+sessionCookie, "CWC_UPLOAD_OWNER="+owner, "CWC_UPLOAD_ROOT="+root)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("Chromium upload failed: %v\n%s", err, out)
		} else {
			t.Log(string(out))
		}
	} else {
		job := beginID(owner, "actual.bin", len(payload))
		for offset := 0; offset < len(payload); offset += protocol.BrowserUploadChunkBytes {
			r := send(owner, "chunk", job, offset, payload[offset:min(len(payload), offset+protocol.BrowserUploadChunkBytes)])
			if r.Code != 200 {
				t.Fatalf("chunk status=%d: %s", r.Code, r.Body.String())
			}
		}
		if r := send(owner, "commit", job, 0, nil); r.Code != 200 || !strings.Contains(r.Body.String(), `"committed":true`) {
			t.Fatalf("commit status=%d: %s", r.Code, r.Body.String())
		}
		if r := send(owner, "commit", job, 0, nil); r.Code != 404 {
			t.Fatalf("replayed commit status=%d", r.Code)
		}
		if r := begin(owner, "actual.bin", len(payload)); r.Code != 409 {
			t.Fatalf("overwrite status=%d: %s", r.Code, r.Body.String())
		}
	}
	actual, err := os.ReadFile(filepath.Join(root, "pictures", "actual.bin"))
	if err != nil || !bytes.Equal(actual, payload) {
		t.Fatalf("bytes on isolated device differ: len=%d err=%v", len(actual), err)
	}
	files, err := os.ReadDir(filepath.Join(root, "pictures"))
	if err != nil || len(files) != 1 {
		t.Fatalf("anonymous temporary files became visible: %v %v", files, err)
	}
	s.mu.Lock()
	traffic := s.usage[f.owner.ID].UsedBytes
	s.mu.Unlock()
	if traffic < int64(len(payload)) {
		t.Fatal("upload traffic bypassed existing device billing")
	}
}
