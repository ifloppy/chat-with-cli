package oauthserver

import (
	_ "embed"
	"errors"
	"html/template"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
	"github.com/ifloppy/chat-with-cli/internal/relay"
)

const ownerDesktopPath = "/account/private-desktop"

//go:embed owner_desktop.html
var ownerDesktopHTML string

//go:embed owner_desktop.js
var ownerDesktopJS []byte
var ownerDesktopPage = template.Must(template.New("private-desktop").Parse(ownerDesktopHTML))

type PrivateDesktopConfig struct {
	Enabled        bool
	OwnerID, Route string
}

type ownerDesktop struct {
	s        *Server
	b        *relay.Broker
	resource privateOwnerResource
	mu       sync.Mutex
	pending  *privateOwnerRequest
	current  *ownerBrowser
}

func (s *Server) RegisterPrivateDesktop(mux *http.ServeMux, b *relay.Broker, c PrivateDesktopConfig) error {
	if !c.Enabled {
		return nil
	}
	s.mu.Lock()
	record := s.deviceRecords[c.Route]
	pub, err := deviceidentity.DecodePublicKey(record.DevicePublicKey)
	id, idErr := deviceidentity.IDFromPublicKey(pub)
	valid := mux != nil && b != nil && s.cfg.Mode == ModePrivate && s.cfg.ModeConfigured && s.base.Scheme == "https" &&
		s.stateLease != nil && !s.cfg.AllowLegacyUnboundAgents && !s.persistenceFault && c.OwnerID != "" && s.users[c.OwnerID].Admin &&
		s.devices[c.Route] == c.OwnerID && record.OwnerID == c.OwnerID && err == nil && idErr == nil && record.ID == id && c.Route == "id/"+id &&
		s.deviceAccessLocked(c.OwnerID, c.Route, "agent:connect", time.Now())
	s.mu.Unlock()
	if !valid {
		return errors.New("private desktop requires pinned private HTTPS OAuth, a single-writer Relay and an enabled owner-enrolled device")
	}
	h := &ownerDesktop{s: s, b: b, resource: privateOwnerResource{Enabled: true, OwnerID: c.OwnerID, Route: c.Route,
		Purpose: deviceidentity.CurrentDesktop, AllowInput: true}}
	// The dedicated upgrade has a separate path so an unsupported Relay can
	// never replace an active MCP Agent. Authenticate the canonical device
	// resource with the normal, one-use Ed25519 challenge before upgrading.
	canonical := "/agent/" + c.Route
	upgrade := s.ProtectScopedResource("agent:connect", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.AcceptOwnerDesktop(w, r, c.Route, c.OwnerID)
	}))
	mux.HandleFunc("GET "+canonical+protocol.DesktopSocketSuffix, func(w http.ResponseWriter, r *http.Request) {
		if r.Host != s.base.Host || r.URL.RawQuery != "" || r.Method != "GET" || len(r.Header.Values("Origin")) != 0 {
			desktopDenied(w)
			return
		}
		q := r.Clone(r.Context())
		q.URL.Path, q.URL.RawPath, q.RequestURI = canonical, "", canonical
		upgrade.ServeHTTP(w, q)
	})
	return h.register(mux, ownerDesktopPath)
}
func (h *ownerDesktop) register(mux *http.ServeMux, ownerDesktopPath string) error {
	mux.HandleFunc("GET "+ownerDesktopPath, h.page)
	mux.HandleFunc("GET "+ownerDesktopPath+"/client.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(ownerDesktopJS)
	})
	mux.HandleFunc("POST "+ownerDesktopPath+"/approve", h.approve)
	for _, op := range []protocol.DesktopOp{protocol.DesktopView, protocol.DesktopInput, protocol.DesktopStop} {
		mux.HandleFunc("POST "+ownerDesktopPath+"/"+string(op), func(w http.ResponseWriter, r *http.Request) { h.action(w, r, op) })
	}
	return nil
}

func desktopDenied(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, "Desktop unavailable. Check your owner login and enabled Agent connection.", http.StatusForbidden)
}

func (h *ownerDesktop) page(w http.ResponseWriter, r *http.Request) {
	nonce := randomToken(24)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; style-src 'nonce-"+nonce+"'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	if !h.s.allowRate(r, "private-desktop-page", 20, time.Minute) {
		rateLimited(w, 60)
		return
	}
	if h.resource.Purpose == deviceidentity.HostDesktop && h.s.hostLoginRequired(w, r) {
		return
	}
	g := h.s.preparePrivateOwner(r, h.b, h.resource)
	if g == nil || !h.b.HasDesktopLink(g.challenge) {
		desktopDenied(w)
		return
	}
	h.mu.Lock()
	if h.current != nil || h.pending != nil && h.pending.confirmed.Load() {
		h.mu.Unlock()
		http.Error(w, "A session is already pending or active.", 409)
		return
	}
	h.pending = g
	h.mu.Unlock()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	h.s.mu.Lock()
	name := h.s.deviceRecords[g.challenge.Route].DisplayName
	owner := h.s.users[g.challenge.OwnerID].Username
	h.s.mu.Unlock()
	if name == "" || name == g.challenge.Route || "id/"+name == g.challenge.Route {
		name = "我的电脑"
	}
	_ = ownerDesktopPage.Execute(w, struct {
		Nonce, CSRF, Device, Owner string
		Request                    deviceidentity.OwnerChallenge
		Host                       bool
	}{nonce, g.csrf, name, owner, g.challenge, g.challenge.Purpose == deviceidentity.HostDesktop})
}

func (h *ownerDesktop) approve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if h.resource.Purpose == deviceidentity.HostDesktop && h.s.hostLoginRequired(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if !h.s.allowRate(r, "private-desktop-confirm", 12, time.Minute) || r.ParseForm() != nil {
		desktopDenied(w)
		return
	}
	h.mu.Lock()
	g := h.pending
	if _, ok := g.confirmBrowser(r); !ok {
		h.mu.Unlock()
		desktopDenied(w)
		return
	}
	h.mu.Unlock()
	l := g.startDesktop(r)
	h.mu.Lock()
	if l == nil || h.pending != g || r.Context().Err() != nil {
		if h.pending == g {
			h.pending = nil
		}
		h.mu.Unlock()
		if l != nil {
			l.cancel()
		}
		g.endDesktop()
		desktopDenied(w)
		return
	}
	h.pending = nil
	a := &ownerBrowser{lease: l, started: time.Now()}
	h.current = a
	h.mu.Unlock()
	go func() {
		a.watch()
		g.endDesktop()
		h.mu.Lock()
		if h.current == a {
			h.current = nil
		}
		h.mu.Unlock()
	}()
	w.WriteHeader(http.StatusNoContent)
}

func (h *ownerDesktop) action(w http.ResponseWriter, r *http.Request, op protocol.DesktopOp) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if r.ParseForm() != nil {
		desktopDenied(w)
		return
	}
	v := r.PostForm
	for _, values := range v {
		if len(values) != 1 || values[0] == "" {
			desktopDenied(w)
			return
		}
	}
	if op != protocol.DesktopInput && len(v) != 0 {
		desktopDenied(w)
		return
	}
	h.mu.Lock()
	a, g := h.current, h.pending
	if op == protocol.DesktopStop && g != nil && g.browser(r) &&
		(g.confirmed.Load() || g.challenge.Purpose == deviceidentity.HostDesktop) {
		h.pending = nil
		h.mu.Unlock()
		g.endDesktop()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	h.mu.Unlock()
	if a == nil || !a.lease.request.browser(r) || !a.lease.live() {
		desktopDenied(w)
		return
	}
	f := protocol.DesktopFrame{Op: op, Scope: a.lease.request.challenge}
	switch op {
	case protocol.DesktopView:
		if !h.s.allowRate(r, "private-desktop-frames", 300, time.Minute) || !a.reading.CompareAndSwap(false, true) {
			desktopDenied(w)
			return
		}
		defer a.reading.Store(false)
	case protocol.DesktopInput:
		f.Receipt, f.Event = v.Get("frame"), v.Get("op")
		switch {
		case (f.Event == "key" || f.Event == "shortcut") && len(v) == 3:
			f.Key = v.Get("key")
		case (f.Event == "click" || f.Event == "right" || f.Event == "move" || f.Event == "wheelUp" || f.Event == "wheelDown") && len(v) == 4,
			f.Event == "drag" && len(v) == 6:
			x, ex := strconv.Atoi(v.Get("x"))
			y, ey := strconv.Atoi(v.Get("y"))
			if ex != nil || ey != nil {
				desktopDenied(w)
				return
			}
			f.X, f.Y = x, y
			if f.Event == "drag" {
				x2, ex := strconv.Atoi(v.Get("x2"))
				y2, ey := strconv.Atoi(v.Get("y2"))
				if ex != nil || ey != nil {
					desktopDenied(w)
					return
				}
				f.X2, f.Y2 = x2, y2
			}
		default:
			desktopDenied(w)
			return
		}
		if !f.Valid() || !h.s.allowRate(r, "private-desktop-input", 900, time.Minute) || !a.writing.CompareAndSwap(false, true) {
			desktopDenied(w)
			return
		}
		defer a.writing.Store(false)
	case protocol.DesktopStop:
		defer a.lease.cancel()
	default:
		desktopDenied(w)
		return
	}
	reply, err := a.lease.request.callDesktop(r, a.lease, f)
	if err != nil {
		a.lease.cancel()
		desktopDenied(w)
		return
	}
	if op == protocol.DesktopView {
		a.last.Store(int64(time.Since(a.started)))
		w.Header().Set("Content-Type", "image/jpeg")
		w.Header().Set("X-CWC-Frame", reply.Receipt)
		if _, err = w.Write(reply.JPEG); err != nil {
			a.lease.cancel()
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
