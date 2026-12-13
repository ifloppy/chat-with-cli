//go:build linux && !android

package engine

import (
	"context"
	"crypto/rand"
	_ "embed"
	"fmt"
	"html/template"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"github.com/ifloppy/chat-with-cli/internal/ownerdesktop"
)

// This loopback adapter is compiled ONLY into the test binary. It supplies
// synthetic authenticated claims, never production cookies or a Relay token.
//
//go:embed testdata/current_desktop.html
var testCurrentPage string

//go:embed testdata/current_desktop.js
var testCurrentScript []byte

type currentTestBrowser struct {
	origin, cookie, csrf string
	source               *currentDesktopSource
	resource             ownerdesktop.Resource
	lease                ownerdesktop.Lease
	stop                 context.CancelFunc
	revoked, used        atomic.Bool
	active               atomic.Pointer[ownerdesktop.Controller]
}

func (b *currentTestBrowser) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	nonce := rand.Text()
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'nonce-"+nonce+"'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	deny := func() { http.Error(w, "Unavailable", http.StatusForbidden) }
	cookies := r.CookiesNamed("fixture_owner")
	if r.Host != strings.TrimPrefix(b.origin, "http://") || r.URL.RawQuery != "" || len(cookies) != 1 || cookies[0].Value != b.cookie || b.revoked.Load() || b.lease.Lifetime.Err() != nil {
		deny()
		return
	}
	if r.Method == http.MethodGet {
		switch r.URL.Path {
		case "/current":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_ = template.Must(template.New("fixture").Parse(testCurrentPage)).Execute(w, struct{ Token, Nonce string }{b.csrf, nonce})
		case "/current/controller.js":
			w.Header().Set("Content-Type", "text/javascript")
			_, _ = w.Write(testCurrentScript)
		default:
			deny()
		}
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if r.Method != http.MethodPost || len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != b.origin ||
		len(r.Header.Values("X-CWC-CSRF")) != 1 || r.Header.Get("X-CWC-CSRF") != b.csrf || r.ParseForm() != nil {
		deny()
		return
	}
	fields := func(names ...string) bool {
		if len(r.PostForm) != len(names) {
			return false
		}
		for _, n := range names {
			if len(r.PostForm[n]) != 1 || r.PostForm.Get(n) == "" {
				return false
			}
		}
		return true
	}
	ctx, s := r.Context(), b.lease.Scope
	c := b.active.Load()
	switch r.URL.Path {
	case "/current/open":
		if !fields("confirm") || r.PostForm.Get("confirm") != "current-screen-and-input" {
			deny()
			return
		}
		opened, err := ownerdesktop.Open(ctx, b.resource, b.lease, b.source.openDevice)
		if err != nil {
			deny()
			return
		}
		b.active.Store(opened)
	case "/current/frame":
		if c == nil || !fields() {
			deny()
			return
		}
		raw, id, err := c.Frame(ctx, s)
		if err != nil {
			deny()
			return
		}
		w.Header().Set("Content-Type", "image/jpeg")
		w.Header().Set("X-CWC-Frame", id)
		_, _ = w.Write(raw)
		return
	case "/current/input":
		if c == nil {
			deny()
			return
		}
		in := ownerdesktop.Input{Op: r.PostForm.Get("op")}
		switch {
		case in.Op == "click" && fields("op", "x", "y", "frame"):
			x, e1 := strconv.Atoi(r.PostForm.Get("x"))
			y, e2 := strconv.Atoi(r.PostForm.Get("y"))
			if e1 != nil || e2 != nil {
				deny()
				return
			}
			in.X, in.Y = x, y
		case in.Op == "key" && fields("op", "key", "frame"):
			in.Key = r.PostForm.Get("key")
		default:
			deny()
			return
		}
		if c.Input(ctx, s, r.PostForm.Get("frame"), in) != nil {
			deny()
			return
		}
	case "/current/stop":
		if !fields() {
			deny()
			return
		}
		if c != nil {
			c.Stop(s)
		}
		b.stop()
	default:
		deny()
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func TestCurrentDesktopBrowserFixture(t *testing.T) {
	if os.Getenv("CWC_CURRENT_DESKTOP_BROWSER") != "1" {
		t.Skip("use scripts/test-current-desktop.sh --browser")
	}
	if os.Getenv("CWC_CURRENT_DESKTOP_FIXTURE") != "1" || os.Getenv("XDG_RUNTIME_DIR") != "/run/test" || os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "" || os.Getenv("DBUS_SESSION_BUS_ADDRESS") == "" {
		t.Fatal("isolated bus and namespace required")
	}
	t.Setenv("XDG_SESSION_TYPE", "wayland")
	for _, mode := range []string{"stop", "revoke", "decline", "kill-switch"} {
		t.Run(mode, func(t *testing.T) {
			portal := newPortalStub(t, "BLUE", mode == "decline")
			identity, err := deviceidentity.Generate()
			if err != nil {
				t.Fatal(err)
			}
			b := &currentTestBrowser{cookie: rand.Text(), csrf: rand.Text(), source: testDesktopSource(t)}
			b.resource = ownerdesktop.Resource{Enabled: true, OwnerID: "test-owner", Route: "id/" + identity.ID(), ConnectionID: rand.Text(), VerifiedKey: identity.PublicKey()}
			b.lease.Scope = ownerdesktop.Scope{UserID: b.resource.OwnerID, Route: b.resource.Route, ConnectionID: b.resource.ConnectionID, BrowserID: rand.Text(), GrantID: rand.Text()}
			b.lease.Lifetime, b.stop = context.WithCancel(t.Context())
			defer b.stop()
			b.lease.ExpiresAt = time.Now().Add(time.Minute)
			b.lease.Allowed = func(s ownerdesktop.Scope) bool { return s == b.lease.Scope && !b.revoked.Load() }
			b.lease.Consume = func(s ownerdesktop.Scope) bool { return b.lease.Allowed(s) && b.used.CompareAndSwap(false, true) }
			ts := httptest.NewUnstartedServer(b)
			b.origin = "http://" + ts.Listener.Addr().String()
			ts.Start()
			defer ts.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			browser := exec.CommandContext(ctx, "/usr/bin/node", "/test-browser.cjs", b.origin, mode)
			browser.Env = append(os.Environ(), "FIXTURE_SESSION="+b.cookie)
			completed := make(chan error, 1)
			go func() {
				raw, err := browser.CombinedOutput()
				if err != nil {
					err = fmt.Errorf("%w: %s", err, raw)
				}
				completed <- err
			}()
			if mode != "decline" {
				for _, want := range []string{"pointer 800 500", "button 1", "button 0", "key a 1", "key a 0"} {
					select {
					case got := <-portal.events:
						if got != want {
							t.Fatalf("expected %q, got %q", want, got)
						}
					case err := <-completed:
						t.Fatal("browser finished before input", err)
					case <-ctx.Done():
						t.Fatal("timed out waiting for fixture input")
					}
				}
				switch mode {
				case "revoke":
					b.revoked.Store(true)
				case "kill-switch":
					if err := os.WriteFile(b.source.engine.cfg.KillSwitchPath, []byte("stop"), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := <-completed; err != nil {
				t.Fatal(err)
			}
			if !b.used.Load() {
				t.Fatal("did not consume explicit consent")
			}
			c := b.active.Load()
			if mode == "decline" {
				portal.mu.Lock()
				defer portal.mu.Unlock()
				if c != nil || len(portal.files) != 0 {
					t.Fatal("frame sent after decline")
				}
				return
			}
			if c == nil {
				t.Fatal("no session")
			}
			select {
			case <-c.Done():
			case <-time.After(3 * time.Second):
				t.Fatal("desktop source not closed")
			}
			if raw, _, err := c.Frame(t.Context(), b.lease.Scope); err == nil || len(raw) != 0 {
				t.Fatal("cached frame available")
			}
			if len(portal.events) != 0 {
				t.Fatal("unexpected additional input")
			}
		})
	}
}
