// Only compiled by TestPrivatePTYBrowser's temporary overlay. There is no
// private browser registration, owner credential or login in the product.
package oauthserver

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/engine"
	"github.com/ifloppy/chat-with-cli/internal/workbenchterm"
)

func init() {
	if len(os.Args) != 2 || os.Args[1] != "test-private-pty-loopback" {
		return
	}
	if err := runPrivateBrowser(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("Chromium → TLS loopback → private project PTY passed")
	os.Exit(0)
}

type fixtureOwner struct {
	origin, owner, csrf, route, grant, id, project string
	engine                                         *engine.Engine
	life                                           context.Context
	enabled, opened                                atomic.Bool
	active                                         atomic.Pointer[privateStream]
	started                                        time.Time
	lastPoll                                       atomic.Int64
}

type privateStream struct {
	engine.PrivatePTY
	output chan []byte
}

func (f *fixtureOwner) live() bool {
	return f.enabled.Load() && f.life.Err() == nil && (!f.opened.Load() ||
		time.Since(f.started)-time.Duration(f.lastPoll.Load()) < 4*time.Second)
}

func runPrivateBrowser() error {
	base, err := os.MkdirTemp("", "cwc-private-browser-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(base)
	project, state := filepath.Join(base, "project"), filepath.Join(base, "device-state")
	if err := os.Mkdir(project, 0700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(project, "fixture-source.txt"), []byte("device-side-marker\n"), 0600); err != nil {
		return err
	}
	e, err := engine.New(engine.Config{Roots: []string{project}, StateDir: state, AllowExec: true, AllowFileWrite: true, ExecSandbox: "landlock", MaxActiveTasks: 1})
	if err != nil {
		return err
	}
	defer e.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	life, revoke := context.WithCancel(ctx)
	defer revoke()
	f := &fixtureOwner{started: time.Now(), owner: randomToken(32), csrf: randomToken(24), route: randomToken(16), grant: randomToken(24), id: randomToken(24), engine: e, life: life, project: project}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	f.origin = "https://" + srv.Listener.Addr().String()
	if !strings.HasPrefix(f.origin, "https://127.0.0.1:") {
		srv.Close()
		return errors.New("fixture is not IPv4 loopback")
	}
	srv.StartTLS()
	defer srv.Close()

	// Pin only this loopback TLS key in Chromium and give Playwright's
	// request client a process-local copy of the test certificate.
	cert := srv.Certificate()
	pin := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	ca := filepath.Join(base, "test-ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0600); err != nil {
		return err
	}

	// This private pipe belongs to the test driver, not to the web page.
	// Only the local controller can grant and revoke, in that exact order.
	cmd := exec.CommandContext(ctx, "python3", "../../scripts/test-private-pty-browser.py")
	cmd.Env = append(os.Environ(), "CWC_TEST_PRIVATE_URL="+f.origin, "CWC_TEST_PRIVATE_OWNER="+f.owner, "NODE_EXTRA_CA_CERTS="+ca, "CWC_TEST_PRIVATE_PIN="+base64.StdEncoding.EncodeToString(pin[:]))
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	ack, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	events := bufio.NewScanner(out)
	if !events.Scan() || events.Text() != "allow" || f.opened.Load() {
		return errors.New("expected local grant before the only open")
	}
	f.lastPoll.Store(int64(time.Since(f.started)))
	f.enabled.Store(true)
	if _, err := fmt.Fprintln(ack, "enabled"); err != nil {
		return err
	}
	end := os.Getenv("CWC_TEST_PRIVATE_END")
	if !events.Scan() || events.Text() != end || !f.opened.Load() {
		return errors.New("no end-of-session signal")
	}
	stream := f.active.Load()
	if stream == nil || !f.live() {
		return errors.New("missing private stream")
	}
	select {
	case <-stream.Done():
		return errors.New("stream already closed before device revocation")
	default:
	}
	switch end {
	case "revoke":
		f.enabled.Store(false)
		revoke()
	case "disconnect":
		// The driver has dropped the browser network. Do not send a stop
		// or cancellation: the local heartbeat lease must expire on its own.
	default:
		return errors.New("unknown session end")
	}
	select {
	case <-stream.Done():
	case <-time.After(6 * time.Second):
		return errors.New("private PTY survived cancellation or disconnect")
	}
	if f.live() {
		return errors.New("stream closed before the connection lease ended")
	}
	if _, err := fmt.Fprintln(ack, "revoked"); err != nil {
		return err
	}
	_ = ack.Close()
	if events.Scan() || events.Err() != nil {
		return errors.New("unexpected controller output")
	}
	if err := cmd.Wait(); err != nil {
		return err
	}
	saved, err := os.ReadFile(filepath.Join(project, "result.txt"))
	if err != nil || string(saved) != "browser-edit\n" {
		return errors.New("device did not observe the editor's saved file")
	}
	files, err := os.ReadDir(filepath.Join(state, "tasks"))
	if err != nil || len(files) != 0 {
		return errors.New("unexpected task journal")
	}
	return nil
}

func (f *fixtureOwner) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	deny := func() { http.Error(w, "fixture denied", 403) }
	cookies := r.CookiesNamed("__Host-cwc-fixture")
	if r.TLS == nil || "https://"+r.Host != f.origin || r.URL.RawQuery != "" || len(cookies) != 1 || cookies[0].Value != f.owner {
		deny()
		return
	}
	if r.Method == "GET" && r.URL.Path == "/" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = privateStart.Execute(w, map[string]string{"Route": f.route, "Grant": f.grant, "CSRF": f.csrf})
		return
	}
	if !strings.HasPrefix(r.URL.Path, terminalPrefix) || !f.live() {
		deny()
		return
	}
	op := strings.TrimPrefix(r.URL.Path, terminalPrefix)
	if r.Method == "GET" {
		assets := map[string][]byte{"app.js": terminalClient, "app.css": terminalStyle, "vt.js": terminalEmulator, "vt.css": terminalEmulatorStyle}
		content, ok := assets[op]
		if !ok {
			deny()
			return
		}
		mime := "text/javascript"
		if strings.HasSuffix(op, ".css") {
			mime = "text/css"
		}
		w.Header().Set("Content-Type", mime+"; charset=utf-8")
		_, _ = w.Write(content)
		return
	}
	if r.Method != "POST" || len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != f.origin {
		deny()
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	if r.ParseForm() != nil {
		deny()
		return
	}
	v := r.PostForm
	for _, values := range v {
		if len(values) != 1 {
			deny()
			return
		}
	}
	if v.Get("csrf_token") != f.csrf || v.Get("route") != f.route || v.Get("grant_id") != f.grant {
		deny()
		return
	}
	if op == "open" {
		if len(v) != 3 || !f.opened.CompareAndSwap(false, true) {
			deny()
			return
		}
		f.lastPoll.Store(int64(time.Since(f.started)))
		f.open(w)
		return
	}
	s := f.active.Load()
	if s == nil || v.Get("session") != f.id {
		deny()
		return
	}
	reply := workbenchterm.Reply{ID: f.id}
	switch op {
	case "read":
		if len(v) != 4 {
			deny()
			return
		}
		f.lastPoll.Store(int64(time.Since(f.started)))
		select {
		case reply.Data = <-s.output:
		case <-time.After(200 * time.Millisecond):
		case <-s.Done():
			deny()
			return
		case <-r.Context().Done():
			return
		}
	case "write":
		input, err := base64.RawURLEncoding.Strict().DecodeString(v.Get("bytes"))
		if err != nil || len(v) != 5 || len(input) == 0 || len(input) > 8192 {
			deny()
			return
		}
		if n, err := s.Write(input); err != nil || n != len(input) {
			deny()
			return
		}
	case "resize":
		cols, cerr := strconv.ParseUint(v.Get("cols"), 10, 16)
		rows, rerr := strconv.ParseUint(v.Get("rows"), 10, 16)
		if len(v) != 6 || cerr != nil || rerr != nil || s.Resize(uint16(cols), uint16(rows)) != nil {
			deny()
			return
		}
	case "stop":
		if len(v) != 4 || s.Close() != nil {
			deny()
			return
		}
	default:
		deny()
		return
	}
	if !f.live() {
		deny()
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(reply)
}

func (f *fixtureOwner) open(w http.ResponseWriter) {
	p, err := f.engine.OpenPrivatePTY(f.life, engine.PrivatePTYSource{
		Enabled: f.enabled.Load(), Root: f.project, AllowWrite: true, OwnerActive: f.live,
	})
	if err != nil {
		http.Error(w, "private PTY not available", 409)
		return
	}
	s := &privateStream{p, make(chan []byte, 2)}
	f.active.Store(s)
	go func() {
		for {
			buf := make([]byte, 8192)
			n, err := p.Read(buf)
			if n > 0 {
				select {
				case s.output <- buf[:n]:
				case <-p.Done():
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	nonce := randomToken(24)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; style-src 'self' 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=' 'sha256-hW4l9tClKU3dD9Mdgc1duaeMvKLN4Glw+NR24fzZPy4=' 'nonce-"+nonce+"'; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'")
	// Same DOM and scripts, different labels so the real project is not
	// mistaken for a disposable /work mount. No production template changes.
	markup := strings.NewReplacer("Isolated terminal", "Private device terminal", "/work · scratch", "Project · fixture", "No network or host files. Closing the page discards this workspace. The Relay can see your session. Do not enter secrets.", "Temporary test project. Changes persist in this project.").Replace(terminalTemplate.Tree.Root.String())
	page := template.Must(template.New("private").Parse(markup))
	_ = page.Execute(w, map[string]string{"Nonce": nonce, "CSRF": f.csrf, "Route": f.route, "Grant": f.grant, "Session": f.id})
}

var privateStart = template.Must(template.New("private-start").Parse(
	"<form action='/account/workbench/terminal/open' method='post'>" +
		"<input type='hidden' name='csrf_token' value='{{.CSRF}}'>" +
		"<input type='hidden' name='route' value='{{.Route}}'>" +
		"<input type='hidden' name='grant_id' value='{{.Grant}}'>" +
		"<button>Open project terminal</button></form>"))
