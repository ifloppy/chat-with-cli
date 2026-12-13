package oauthserver

import (
	"context"
	"encoding/base64"
	"errors"
	"html/template"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
	"github.com/ifloppy/chat-with-cli/internal/relay"
)

const ownerTerminalPath = "/account/private-terminal"

// No automatic upgrade of workbench or account grants. One configured owner,
// one immutable device, one browser at a time. Never attach a detached task.
type PrivateTerminalConfig struct {
	Enabled        bool
	OwnerID, Route string
	ProjectWrite   bool
}

type ownerTerminal struct {
	s        *Server
	b        *relay.Broker
	resource privateOwnerResource
	mu       sync.Mutex
	pending  *privateOwnerRequest
	current  *ownerBrowser
}

type ownerBrowser struct {
	id                                 string
	lease                              *privateOwnerLease
	viewed, reading, writing, stopping atomic.Bool
	started                            time.Time
	last                               atomic.Int64
}

func (s *Server) RegisterPrivateTerminal(mux *http.ServeMux, b *relay.Broker, c PrivateTerminalConfig) error {
	if !c.Enabled {
		return nil
	}
	s.mu.Lock()
	valid := b != nil && mux != nil && s.cfg.Mode == ModePrivate && s.cfg.ModeConfigured && s.base.Scheme == "https" &&
		!s.cfg.AllowLegacyUnboundAgents && s.stateLease != nil && c.OwnerID != "" && s.users[c.OwnerID].Admin &&
		s.devices[c.Route] == c.OwnerID && c.Route == "id/"+s.deviceRecords[c.Route].ID && s.deviceRecords[c.Route].DevicePublicKey != ""
	s.mu.Unlock()
	if !valid {
		return errors.New("private terminal needs an enrolled owner device, pinned private HTTPS OAuth and single-writer state")
	}
	h := &ownerTerminal{s: s, b: b, resource: privateOwnerResource{Enabled: true, OwnerID: c.OwnerID, Route: c.Route,
		Purpose: deviceidentity.OwnerShell, AllowInput: true, ProjectWrite: c.ProjectWrite}}
	return h.register(mux, ownerTerminalPath)
}

func (h *ownerTerminal) register(mux *http.ServeMux, pathPrefix string) error {
	mux.HandleFunc("GET "+pathPrefix, h.prepare)
	mux.HandleFunc("POST "+pathPrefix+"/approve", h.approve)
	mux.HandleFunc("GET "+pathPrefix+"/session", h.view)
	for path, op := range map[string]protocol.OwnerShellOp{"read": protocol.ShellRead, "write": protocol.ShellWrite, "resize": protocol.ShellResize, "stop": protocol.ShellStop} {
		mux.HandleFunc("POST "+pathPrefix+"/"+path, func(w http.ResponseWriter, r *http.Request) { h.action(w, r, op) })
	}
	for name, data := range map[string][]byte{"vt.js": terminalEmulator, "app.js": terminalClient, "vt.css": terminalEmulatorStyle, "app.css": terminalStyle} {
		mux.HandleFunc("GET "+pathPrefix+"/"+name, func(w http.ResponseWriter, r *http.Request) {
			if name == "vt.js" || name == "app.js" {
				w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
			} else {
				w.Header().Set("Content-Type", "text/css; charset=utf-8")
			}
			w.Header().Set("X-Content-Type-Options", "nosniff")
			_, _ = w.Write(data)
		})
	}
	return nil
}

func ownerDenied(w http.ResponseWriter) {
	http.Error(w, "Owner terminal unavailable. Check your account, device and local confirmation.", http.StatusForbidden)
}

func (h *ownerTerminal) prepare(w http.ResponseWriter, r *http.Request) {
	nonce := terminalHeaders(w)
	w.Header().Set("Referrer-Policy", "same-origin")
	if h.resource.Purpose == deviceidentity.HostShell && h.s.hostLoginRequired(w, r) {
		return
	}
	if !h.s.allowRate(r, "owner-intent", 15, time.Minute) || !h.b.DeviceSupportsFeature(h.resource.Route, h.resource.Purpose) {
		ownerDenied(w)
		return
	}
	g := h.s.preparePrivateOwner(r, h.b, h.resource)
	if g == nil {
		ownerDenied(w)
		return
	}
	h.mu.Lock()
	if h.current != nil && h.current.lease.lifetime.Err() == nil || h.pending != nil && h.pending.confirmed.Load() && time.Now().Unix() < h.pending.challenge.ConfirmBy {
		h.mu.Unlock()
		http.Error(w, "A terminal is already active or awaiting approval.", 409)
		return
	}
	h.pending = g
	h.mu.Unlock()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if h.resource.Purpose == deviceidentity.HostShell {
		owner, name := g.displayLabels()
		_ = hostConfirmation.Execute(w, struct{ Nonce, CSRF, Route, Owner, Device string }{nonce, g.csrf, g.challenge.Route, owner, name})
		return
	}
	_ = ownerConfirmation.Execute(w, struct {
		Nonce, CSRF, Route, Owner string
		Write                     bool
	}{nonce, g.csrf, h.resource.Route, h.resource.OwnerID, h.resource.ProjectWrite})
}

func (h *ownerTerminal) approve(w http.ResponseWriter, r *http.Request) {
	terminalHeaders(w)
	if h.resource.Purpose == deviceidentity.HostShell && h.s.hostLoginRequired(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	if !h.s.allowRate(r, "owner-consent-form", 30, time.Minute) || r.ParseForm() != nil {
		ownerDenied(w)
		return
	}
	h.mu.Lock()
	g := h.pending
	if g == nil || !g.browser(r) || g.confirmed.Load() {
		h.mu.Unlock()
		ownerDenied(w)
		return
	}
	// Reserve this confirmation before dispatch. No lock is held during the
	// potentially long device decision.
	if _, ok := g.confirmBrowser(r); !ok {
		h.mu.Unlock()
		ownerDenied(w)
		return
	}
	if !h.s.allowRate(r, "owner-consent", 6, time.Minute) {
		h.pending = nil
		h.mu.Unlock()
		rateLimited(w, 60)
		return
	}
	h.mu.Unlock()
	lease := g.startShell(context.Background(), r)
	h.mu.Lock()
	if h.pending != g || lease == nil || r.Context().Err() != nil {
		if lease != nil {
			lease.cancel()
		}
		if h.pending == g {
			h.pending = nil
		}
		h.mu.Unlock()
		g.endHostShell()
		ownerDenied(w)
		return
	}
	h.pending = nil
	a := &ownerBrowser{id: randomToken(24), lease: lease, started: time.Now()}
	h.current = a
	h.mu.Unlock()
	go func() {
		a.watch()
		g.endHostShell()
		h.mu.Lock()
		if h.current == a {
			h.current = nil
		}
		h.mu.Unlock()
	}()
	w.WriteHeader(http.StatusNoContent)
}

func (a *ownerBrowser) watch() {
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	defer a.lease.cancel()
	for {
		select {
		case <-a.lease.lifetime.Done():
			return
		case <-tick.C:
			if time.Since(a.started)-time.Duration(a.last.Load()) >= 4*time.Second {
				return
			}
		}
	}
}

func (h *ownerTerminal) active() *ownerBrowser { h.mu.Lock(); defer h.mu.Unlock(); return h.current }

func (h *ownerTerminal) view(w http.ResponseWriter, r *http.Request) {
	nonce := terminalHeaders(w)
	w.Header().Set("Referrer-Policy", "same-origin")
	a := h.active()
	cookies := r.CookiesNamed(sessionCookie)
	if a == nil || len(cookies) != 1 || tokenKey(cookies[0].Value) != a.lease.request.session ||
		r.Host != h.s.base.Host || r.URL.RawQuery != "" || len(r.Header.Values("Authorization")) != 0 ||
		!a.lease.live() || !a.viewed.CompareAndSwap(false, true) {
		ownerDenied(w)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = terminalTemplate.Execute(w, terminalPage{Nonce: nonce, CSRF: a.lease.request.csrf, Session: a.id, Private: true, Host: h.resource.Purpose == deviceidentity.HostShell, ProjectWrite: h.resource.ProjectWrite})
}

func (g *privateOwnerRequest) endHostShell() {
	if g != nil && g.challenge.Purpose == deviceidentity.HostShell && !g.hostShellStopped.Swap(true) && g.confirmed.Load() {
		g.broker.EndHostTerminal(g.challenge)
	}
}

// An empty Stop belongs to the confirmation document, not a viewed session.
// The original login, exact Origin and one-use CSRF must match. A reordered
// Stop can also consume an intent before its approval POST is admitted.
func (h *ownerTerminal) cancelIntent(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	g := h.pending
	switch {
	case g != nil && g.browser(r):
		h.pending = nil
	case h.current != nil && !h.current.viewed.Load() && h.current.lease.request.browser(r):
		g = h.current.lease.request
		h.current.lease.cancel()
	default:
		h.mu.Unlock()
		ownerDenied(w)
		return
	}
	h.mu.Unlock()
	g.endHostShell()
	w.WriteHeader(http.StatusNoContent)
}

func (h *ownerTerminal) action(w http.ResponseWriter, r *http.Request, op protocol.OwnerShellOp) {
	w.Header().Set("Cache-Control", "no-store")
	if op == protocol.ShellStop && h.resource.Purpose == deviceidentity.HostShell {
		r.Body = http.MaxBytesReader(w, r.Body, 2048)
		if r.ParseForm() != nil {
			ownerDenied(w)
			return
		}
		if len(r.PostForm) == 0 {
			h.cancelIntent(w, r)
			return
		}
	}
	a := h.active()
	if a == nil || a.stopping.Load() || !a.viewed.Load() || !a.lease.request.browser(r) || !a.lease.live() {
		ownerDenied(w)
		return
	}
	if !h.s.allowRate(r, "owner-"+string(op), 480, time.Minute) {
		rateLimited(w, 60)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if r.ParseForm() != nil || r.PostForm.Get("session") != a.id {
		ownerDenied(w)
		return
	}
	v := r.PostForm
	for _, values := range v {
		if len(values) != 1 {
			ownerDenied(w)
			return
		}
	}
	f := protocol.OwnerShellFrame{Op: op, Scope: a.lease.request.challenge}
	switch op {
	case protocol.ShellRead:
		if len(v) != 1 || !a.reading.CompareAndSwap(false, true) {
			ownerDenied(w)
			return
		}
		defer a.reading.Store(false)
	case protocol.ShellStop:
		if len(v) != 1 || !a.stopping.CompareAndSwap(false, true) {
			ownerDenied(w)
			return
		}
		defer a.lease.cancel()
	case protocol.ShellWrite:
		data, err := base64.RawURLEncoding.Strict().DecodeString(v.Get("bytes"))
		if err != nil || len(v) != 2 {
			ownerDenied(w)
			return
		}
		f.Data = data
	case protocol.ShellResize:
		cols, cerr := strconv.ParseUint(v.Get("cols"), 10, 16)
		rows, rerr := strconv.ParseUint(v.Get("rows"), 10, 16)
		if len(v) != 3 || cerr != nil || rerr != nil {
			ownerDenied(w)
			return
		}
		f.Cols, f.Rows = uint16(cols), uint16(rows)
	default:
		ownerDenied(w)
		return
	}
	if !f.Valid() {
		ownerDenied(w)
		return
	}
	if op == protocol.ShellWrite || op == protocol.ShellResize {
		if !a.writing.CompareAndSwap(false, true) {
			ownerDenied(w)
			return
		}
		defer a.writing.Store(false)
	}
	reply, err := a.lease.request.callShell(r, a.lease, f)
	if err != nil {
		// Stop aborts a pending browser read before awaiting the Agent's
		// teardown acknowledgement. That canceled read must not race the
		// authorized stop. A lost browser still hits the heartbeat deadline.
		if !a.stopping.Load() && !(op == protocol.ShellRead && r.Context().Err() != nil) {
			a.lease.cancel()
		}
		ownerDenied(w)
		return
	}
	if op == protocol.ShellRead {
		a.last.Store(int64(time.Since(a.started)))
	}
	writeJSON(w, http.StatusOK, struct{ Data []byte }{reply.Data})
}

var ownerConfirmation = template.Must(template.New("private-consent").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Private device terminal · CWC</title><link rel="stylesheet" href="/account/private-terminal/app.css"></head>
<body><main><a href="/admin">← Admin</a><h2>Private device terminal</h2>
<p>Owner <code>{{.Owner}}</code><br>Device <code>{{.Route}}</code></p>
<p>Interactive Bash on the device’s selected project. {{if .Write}}Files can be changed or deleted.{{else}}The project is read-only.{{end}}
The Relay can see keystrokes and output. Do not enter secrets.</p>
<p>One session, up to 5 minutes. Confirm on the device within 75 seconds. Stop from the terminal or with Ctrl+C in the local Agent.</p>
<form id="request" data-csrf="{{.CSRF}}">
<input type="hidden" name="purpose" value="owner-shell-v1"><input type="hidden" name="route" value="{{.Route}}">
<input type="hidden" name="input" value="yes">{{if .Write}}<input type="hidden" name="project_write" value="yes">{{end}}
<input type="hidden" name="confirm" value="yes"><button>Request project terminal</button></form>
<p id="status" role="status"></p></main>
<script nonce="{{.Nonce}}">
const request=document.getElementById("request"),statusLine=document.getElementById("status");
request.onsubmit=async event=>{
 event.preventDefault();
 request.querySelector("button").disabled=true;
 statusLine.textContent="Confirm on your device…";
 try {
  const result=await fetch("/account/private-terminal/approve",{method:"POST",credentials:"same-origin",redirect:"error",cache:"no-store",headers:{"X-CWC-Owner-CSRF":request.dataset.csrf},body:new URLSearchParams(new FormData(request)),signal:AbortSignal.timeout(80000)});
  if(result.status!==204) throw Error();
  location.replace("/account/private-terminal/session");
 } catch { statusLine.textContent="Request declined or expired. Reload to start a new one."; }
};
</script></body></html>`))
