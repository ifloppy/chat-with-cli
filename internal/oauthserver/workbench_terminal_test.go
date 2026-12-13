package oauthserver

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/protocol"
	"github.com/ifloppy/chat-with-cli/internal/workbenchterm"
)

type observedRunner struct {
	inner  workbenchterm.IsolatedRunner
	closed atomic.Int32
}
type observedPTY struct {
	io.ReadWriteCloser
	owner *observedRunner
}

func (p observedPTY) Resize(c, r uint16) error {
	return p.ReadWriteCloser.(interface{ Resize(uint16, uint16) error }).Resize(c, r)
}
func (p observedPTY) Close() error {
	err := p.ReadWriteCloser.Close()
	p.owner.closed.Add(1)
	return err
}

func (r *observedRunner) StartIsolated(ctx context.Context, s workbenchterm.Scope) (io.ReadWriteCloser, error) {
	p, err := r.inner.StartIsolated(ctx, s)
	if err != nil {
		return nil, err
	}
	return observedPTY{p, r}, nil
}

func newTerminalLoopback(t *testing.T, runner workbenchterm.IsolatedRunner) (*workbenchLoopback, *http.ServeMux) {
	t.Helper()
	service := workbenchterm.NewService(runner)
	f := newWorkbenchLoopback(t, protocol.WorkbenchHandlers{protocol.WorkbenchTerminal: service.Handle}, workbenchTerminal)
	mux := http.NewServeMux()
	f.pilot.registerGrantRoutes(mux)
	f.pilot.registerTerminalRoutes(mux)
	f.mux.Handle("GET /account", SecurityHeaders(http.HandlerFunc(f.server.handleAccount)))
	f.mux.Handle("/account/", SecurityHeaders(mux))
	return f, mux
}

func TestWorkbenchTerminalRequestBoundary(t *testing.T) {
	f, mux := newTerminalLoopback(t, nil)
	action := func(r *http.Request, op string, fields map[string]string) int {
		req := r.Clone(t.Context())
		req.URL.Path = terminalPrefix + op
		req.PostForm.Set("route", f.route)
		req.PostForm.Set("grant_id", f.grantID)
		for k, v := range fields {
			req.PostForm.Set(k, v)
		}
		wire := httptest.NewRequest(http.MethodPost, req.URL.String(), strings.NewReader(req.PostForm.Encode()))
		wire.Header = req.Header.Clone()
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, wire)
		return w.Code
	}
	for _, user := range []*http.Request{f.ownerPost, f.otherPost} {
		if got := action(user, "open", nil); got != 403 {
			t.Fatalf("wrong user: %d", got)
		}
	}
	for _, fields := range []map[string]string{{"route": controlTestRoute}, {"grant_id": "legacy-share"}, {"csrf_token": "invalid"}} {
		if got := action(f.guestPost, "open", fields); got != 403 {
			t.Fatalf("scope boundary: %d", got)
		}
	}
	for _, fields := range []map[string]string{{"command": "test"}, {"cwd": "/"}, {"session": "external-task"}, {"host": "example.test"}, {"bytes": "YQ"}} {
		if got := action(f.guestPost, "open", fields); got != 400 {
			t.Fatalf("forbidden request parameters: %d", got)
		}
	}
	for _, fields := range []map[string]string{
		{"session": "id", "bytes": "not+base64"},
		{"session": "id", "bytes": "YQ", "data": "a"},
		{"session": "id", "bytes": "YQ", "data": ""},
		{"session": "id", "bytes": strings.Repeat("YWFh", 2731)},
	} {
		if got := action(f.guestPost, "write", fields); got != http.StatusBadRequest {
			t.Fatalf("malformed or ambiguous terminal input: %d", got)
		}
	}
	if got := action(f.guestPost, "open", nil); got != 409 {
		t.Fatalf("without provider must fail closed: %d", got)
	}
}

func TestWorkbenchTerminalBrowser(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getenv("CWC_WORKBENCH_BROWSER_TEST") != "1" || os.Getenv("CWC_WORKBENCH_LINUX_TEST") != "1" {
		t.Skip("requires explicit opt-in, systemd user scopes, bubblewrap, Playwright and Chromium")
	}
	runner, err := workbenchterm.NewLinuxRunner()
	if err != nil {
		t.Fatal(err)
	}
	observed := &observedRunner{inner: runner}
	f, _ := newTerminalLoopback(t, observed)
	owner, _ := f.ownerPost.Cookie(sessionCookie)
	guest, _ := f.guestPost.Cookie(sessionCookie)
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "python3", "../../scripts/test-workbench-terminal.py")
	cmd.Env = append(os.Environ(), "CWC_TEST_RELAY="+f.cfg.PublicURL, "CWC_TEST_COOKIE="+sessionCookie, "CWC_TEST_OWNER="+owner.Value, "CWC_TEST_GUEST="+guest.Value)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("browser failed: %v\n%s", err, out)
	}
	fmt.Print(strings.TrimSpace(string(out)) + "\n")
	deadline := time.Now().Add(5 * time.Second)
	for observed.closed.Load() != 2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if observed.closed.Load() != 2 {
		t.Fatal("stop and grant revocation did not both reap the PTY")
	}
}

type inertTerminalRunner struct{ closed chan struct{} }
type inertTerminal struct {
	*io.PipeReader
	w      *io.PipeWriter
	closed chan struct{}
}

func (r inertTerminalRunner) StartIsolated(context.Context, workbenchterm.Scope) (io.ReadWriteCloser, error) {
	read, write := io.Pipe()
	return &inertTerminal{read, write, r.closed}, nil
}

func (p *inertTerminal) Write(data []byte) (int, error) { return len(data), nil }
func (p *inertTerminal) Close() error {
	defer close(p.closed)
	_ = p.w.Close()
	return p.PipeReader.Close()
}

func TestWorkbenchTerminalReconnectAndExpiry(t *testing.T) {
	for _, mode := range []string{"replace", "expire", "browser logout", "owner takeover"} {
		t.Run(mode, func(t *testing.T) {
			runner := inertTerminalRunner{make(chan struct{})}
			f, _ := newTerminalLoopback(t, runner)
			p := f.pilot
			if mode == "expire" {
				s := f.server
				s.mu.Lock()
				k := deviceShareKey(f.route, f.guest.ID)
				g := p.access.grants[k]
				g.expires = time.Now().Add(700 * time.Millisecond)
				p.access.grants[k] = g
				s.mu.Unlock()
			}
			permit, ok := p.access.authorize(f.guestPost, f.route, f.grantID, workbenchTerminal)
			if !ok {
				t.Fatal("valid terminal permit not available")
			}
			request := func(op, id string) json.RawMessage {
				body, _ := json.Marshal(workbenchterm.Request{Operation: op, ID: id})
				return body
			}
			response, err := p.dispatchWorkbench(t.Context(), permit, request("open", ""))
			var reply workbenchterm.Reply
			if err != nil || json.Unmarshal(response, &reply) != nil || reply.ID == "" {
				t.Fatal("open failed", err)
			}
			if _, err := p.dispatchWorkbench(t.Context(), permit, request("read", "unrelated")); err == nil {
				t.Fatal("foreign terminal handle accepted")
			}
			switch mode {
			case "replace":
				p.broker.DisconnectDevice(f.route)
				deadline := time.Now().Add(4 * time.Second)
				for {
					status := p.broker.DeviceStatuses()[f.route]
					if status.Online && status.ConnectionID != permit.connectionID && p.broker.DeviceSupportsFeature(f.route, string(protocol.WorkbenchTerminal)) {
						break
					}
					if time.Now().After(deadline) {
						t.Fatal("Agent failed to reconnect")
					}
					time.Sleep(10 * time.Millisecond)
				}
				next, ok := p.access.authorize(f.guestPost, f.route, f.grantID, workbenchTerminal)
				if !ok {
					t.Fatal("fresh connection did not receive a new permit")
				}
				if _, err := p.dispatchWorkbench(t.Context(), next, request("read", reply.ID)); err == nil {
					t.Fatal("terminal inherited by replacement connection")
				}
			case "expire":
				time.Sleep(time.Until(permit.grant.expires) + 20*time.Millisecond)
			case "browser logout":
				f.server.mu.Lock()
				delete(f.server.sessions, permit.grant.acceptedBy)
				f.server.mu.Unlock()
			case "owner takeover":
				s := f.server
				s.mu.Lock()
				rec := s.deviceRecords[f.route]
				rec.ExclusiveControl = true
				s.deviceRecords[f.route] = rec
				s.deviceControls[f.route] = &deviceControlState{Holder: f.owner.ID, Until: time.Now().Add(time.Minute), Active: map[string]int{}}
				s.mu.Unlock()
			}
			if _, err := p.dispatchWorkbench(t.Context(), permit, request("read", reply.ID)); err == nil {
				t.Fatal("old permit retained terminal access")
			}
			select {
			case <-runner.closed:
			case <-time.After(5 * time.Second):
				t.Fatal("terminal survived lost authorization")
			}
		})
	}
}
