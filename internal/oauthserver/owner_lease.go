package oauthserver

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"github.com/ifloppy/chat-with-cli/internal/ownerdesktop"
	"github.com/ifloppy/chat-with-cli/internal/relay"
)

// An operator-created, exact resource for one owner, one enrolled device and
// one purpose. Never infer this from account roles, a share or a profile.
// No configuration or legacy permission enables a resource implicitly.
type privateOwnerResource struct {
	Enabled                  bool
	OwnerID, Route, Purpose  string
	AllowInput, ProjectWrite bool
}

// One prepared confirmation per login, not a transferable bearer grant.
// Request objects and secrets must stay on the private Relay.
type privateOwnerRequest struct {
	s                  *Server
	broker             *relay.Broker
	session, csrf      string
	challenge          deviceidentity.OwnerChallenge
	key                ed25519.PublicKey
	confirmed, claimed atomic.Bool
	hostShellStopped   atomic.Bool
	// Reuse the valid account login; invalidate a prepared request or an
	// active lease if the password changes. No credentials leave the Relay.
	passwordVersion string
}

func (s *Server) preparePrivateOwner(r *http.Request, b *relay.Broker, cfg privateOwnerResource) *privateOwnerRequest {
	if !cfg.Enabled || cfg.OwnerID == "" || cfg.Route == "" || b == nil || r == nil || r.Method != http.MethodGet ||
		r.Host != s.base.Host || r.URL.RawQuery != "" || len(r.Header.Values("Authorization")) != 0 ||
		cfg.ProjectWrite && (cfg.Purpose != deviceidentity.OwnerShell || !cfg.AllowInput) ||
		!(cfg.Purpose == deviceidentity.OwnerShell || (cfg.Purpose == deviceidentity.HostShell || cfg.Purpose == deviceidentity.HostDesktop || cfg.Purpose == deviceidentity.CurrentDesktop) && cfg.AllowInput) {
		return nil
	}
	cookies := r.CookiesNamed(sessionCookie)
	if len(cookies) != 1 || cookies[0].Value == "" {
		return nil
	}
	g := &privateOwnerRequest{s: s, broker: b, session: tokenKey(cookies[0].Value), csrf: randomToken(32)}
	now := time.Now()
	g.challenge = deviceidentity.OwnerChallenge{
		Origin: s.base.Scheme + "://" + s.base.Host, OwnerID: cfg.OwnerID, Route: cfg.Route, Purpose: cfg.Purpose, AllowInput: cfg.AllowInput, ProjectWrite: cfg.ProjectWrite,
		ConfirmBy: now.Add(75 * time.Second).Unix(), ExpiresAt: now.Add(5 * time.Minute).Unix(), BrowserID: randomToken(24), GrantID: randomToken(24),
	}
	s.mu.Lock()
	g.key, _ = deviceidentity.DecodePublicKey(s.deviceRecords[cfg.Route].DevicePublicKey)
	if cfg.Purpose == deviceidentity.HostShell || cfg.Purpose == deviceidentity.HostDesktop {
		g.passwordVersion = tokenKey(s.users[cfg.OwnerID].PasswordHash)
	}
	allowed := g.validLocked("", now)
	s.mu.Unlock()
	if !allowed {
		return nil
	}
	status := b.DeviceStatuses()[cfg.Route]
	if !status.Online || status.Device != cfg.Route || status.ConnectionID == "" {
		return nil
	}
	g.challenge.ConnectionID = status.ConnectionID
	return g
}

// An existing service may be toggled to public at runtime. Require a pinned
// private mode and the production single-writer safety lease, not merely a
// private-looking URL. Do not treat ephemeral recovery sessions as logins.
func (g *privateOwnerRequest) validLocked(fingerprint string, now time.Time) bool {
	s, c := g.s, g.challenge
	if g.hostShellStopped.Load() {
		return false
	}
	select {
	case <-s.usageStop:
		return false
	default:
	}
	session, ok := s.sessions[g.session]
	_, recovery := s.ephemeralSessions[g.session]
	age := now.Sub(time.Unix(session.LastReauthAt, 0))
	if c.Purpose == deviceidentity.HostShell || c.Purpose == deviceidentity.HostDesktop {
		pin := s.hostTerminal
		pinned := pin.Enabled && pin.OwnerID == c.OwnerID && pin.Route == c.Route
		if c.Purpose == deviceidentity.HostDesktop {
			d := s.hostDesktop
			pinned = d.Enabled && d.OwnerID == c.OwnerID && d.Route == c.Route && d.Origin == c.Origin && d.Origin == "https://"+s.base.Host
		}
		if s.cfg.Mode != ModePublic || !pinned ||
			!c.AllowInput || c.ProjectWrite || g.passwordVersion == "" || s.users[c.OwnerID].PasswordHash == "" ||
			tokenKey(s.users[c.OwnerID].PasswordHash) != g.passwordVersion {
			return false
		}
	} else if s.cfg.Mode != ModePrivate || !s.users[c.OwnerID].Admin || age < 0 || age > 15*time.Minute {
		return false
	}
	if !s.cfg.ModeConfigured || s.base.Scheme != "https" || s.cfg.AllowLegacyUnboundAgents ||
		s.stateLease == nil || s.persistenceFault || s.killSwitch || !s.agentEnabled || !s.mcpEnabled ||
		!ok || recovery || session.UserID != c.OwnerID || session.Expires <= now.Unix() ||
		!s.activeUserLocked(c.OwnerID) || now.Unix() >= c.ExpiresAt ||
		s.devices[c.Route] != c.OwnerID || !s.deviceAccessLocked(c.OwnerID, c.Route, "agent:connect", now) {
		return false
	}
	record := s.deviceRecords[c.Route]
	id, err := deviceidentity.IDFromPublicKey(g.key)
	if err != nil || c.Route != "id/"+id || record.ID != id || record.OwnerID != c.OwnerID ||
		record.DevicePublicKey != deviceidentity.EncodePublicKey(g.key) {
		return false
	}
	if fingerprint == "" {
		return true // browser intent only, not a usable grant
	}
	token, ok := s.access[fingerprint]
	client := s.clients[token.ClientID]
	return ok && token.Expires > now.Unix() && token.UserID == c.OwnerID && client.DeviceKeyVerified &&
		client.DeviceID == id && client.DevicePublicKey == record.DevicePublicKey &&
		s.verifyAccessKeyLocked(fingerprint, s.absolute("/agent/"+c.Route), "agent:connect")
}

// Human-readable labels only. Authorization uses the signed request, never
// a username, alias or display name.
func (g *privateOwnerRequest) displayLabels() (string, string) {
	g.s.mu.Lock()
	name := g.s.deviceRecords[g.challenge.Route].DisplayName
	owner := g.s.users[g.challenge.OwnerID].Username
	g.s.mu.Unlock()
	if name == "" || name == g.challenge.Route || "id/"+name == g.challenge.Route {
		name = "我的电脑"
	}
	return owner, name
}

// Use a one-request synchronizer token, never the existing account/workbench
// CSRF cookie. Post headers must accompany EACH operation, including frames.
func (g *privateOwnerRequest) browser(r *http.Request) bool {
	if g == nil || r == nil || r.Method != http.MethodPost || r.Host != g.s.base.Host || r.URL.RawQuery != "" ||
		len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Origin")) != 1 ||
		r.Header.Get("Origin") != g.challenge.Origin || len(r.Header.Values("X-CWC-Owner-CSRF")) != 1 ||
		subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CWC-Owner-CSRF")), []byte(g.csrf)) != 1 {
		return false
	}
	cookies := r.CookiesNamed(sessionCookie)
	return len(cookies) == 1 && cookies[0].Value != "" && tokenKey(cookies[0].Value) == g.session
}

// Only a navigation hint. This check grants nothing; the owner, signed
// device, login and intent are still checked in prepare and confirm.
func (s *Server) hostLoginRequired(w http.ResponseWriter, r *http.Request) bool {
	cookies := r.CookiesNamed(sessionCookie)
	if len(cookies) == 1 && cookies[0].Value != "" {
		s.mu.Lock()
		record, ok := s.sessions[tokenKey(cookies[0].Value)]
		valid := ok && record.Expires > time.Now().Unix() && s.activeUserLocked(record.UserID)
		s.mu.Unlock()
		if valid {
			return false
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-CWC-Login", "/account")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte(`<!doctype html><html lang="zh-CN"><meta name="viewport" content="width=device-width, initial-scale=1"><title>登录 CWC</title><p>请先<a href="/account">登录 CWC</a>，再从「我的设备」进入。</p></html>`))
	return true
}

// The browser must positively confirm the operation shown. The device sees
// the challenge only afterwards. The caller must parse a bounded form first.
func (g *privateOwnerRequest) confirmBrowser(r *http.Request) (deviceidentity.OwnerChallenge, bool) {
	if !g.browser(r) {
		return deviceidentity.OwnerChallenge{}, false
	}
	fields := 4
	if g.challenge.Purpose == deviceidentity.OwnerShell && g.challenge.ProjectWrite {
		fields++
		if r.PostForm.Get("project_write") != "yes" {
			return deviceidentity.OwnerChallenge{}, false
		}
	}
	if len(r.PostForm) != fields || r.PostForm.Get("confirm") != "yes" ||
		r.PostForm.Get("purpose") != g.challenge.Purpose || r.PostForm.Get("route") != g.challenge.Route {
		return deviceidentity.OwnerChallenge{}, false
	}
	input := "no"
	if g.challenge.AllowInput {
		input = "yes"
	}
	if r.PostForm.Get("input") != input {
		return deviceidentity.OwnerChallenge{}, false
	}
	for _, values := range r.PostForm {
		if len(values) != 1 {
			return deviceidentity.OwnerChallenge{}, false
		}
	}
	if (g.challenge.Purpose == deviceidentity.HostShell || g.challenge.Purpose == deviceidentity.HostDesktop) &&
		!g.s.allowRate(r, "host-owner-confirm", 5, time.Minute) {
		return deviceidentity.OwnerChallenge{}, false
	}
	g.s.mu.Lock()
	defer g.s.mu.Unlock()
	now := time.Now()
	if now.Unix() >= g.challenge.ConfirmBy || !g.validLocked("", now) || !g.confirmed.CompareAndSwap(false, true) {
		return deviceidentity.OwnerChallenge{}, false
	}
	return g.challenge, true
}

type privateOwnerLease struct {
	request     *privateOwnerRequest
	fingerprint string
	lifetime    context.Context
	cancel      context.CancelFunc
	consumed    atomic.Bool
}

func (g *privateOwnerRequest) confirmDevice(parent context.Context, proof deviceidentity.OwnerProof) *privateOwnerLease {
	if g == nil || parent == nil || parent.Err() != nil || !g.confirmed.Load() || !g.challenge.Verify(g.key, proof) {
		return nil
	}
	c := g.challenge
	gone, ok := g.broker.MatchOwnerLink(c.Route, c.ConnectionID, proof.Fingerprint)
	if !ok || c.Purpose == deviceidentity.HostDesktop && !g.broker.HasDesktopLink(c) {
		return nil
	}
	g.s.mu.Lock()
	now := time.Now()
	ok = now.Unix() < c.ConfirmBy && g.validLocked(proof.Fingerprint, now) && g.claimed.CompareAndSwap(false, true)
	g.s.mu.Unlock()
	if !ok {
		return nil
	}
	life, cancel := context.WithDeadline(parent, time.Unix(c.ExpiresAt, 0))
	l := &privateOwnerLease{request: g, fingerprint: proof.Fingerprint, lifetime: life, cancel: cancel}
	go func() {
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		defer cancel()
		for {
			select {
			case <-life.Done():
				return
			case <-gone:
				return
			case <-g.s.usageStop:
				return
			case <-ticker.C:
				if !l.live() {
					return
				}
			}
		}
	}()
	return l
}

func (l *privateOwnerLease) live() bool {
	if l == nil || l.lifetime == nil || l.lifetime.Err() != nil {
		return false
	}
	g := l.request
	g.s.mu.Lock()
	ok := g.validLocked(l.fingerprint, time.Now())
	g.s.mu.Unlock()
	if ok {
		_, ok = g.broker.MatchOwnerLink(g.challenge.Route, g.challenge.ConnectionID, l.fingerprint)
	}
	if !ok {
		l.cancel()
		return false
	}
	return l.lifetime.Err() == nil
}

type privateOwnerAction uint8

const (
	ownerView privateOwnerAction = iota + 1
	ownerInput
	ownerRead
	ownerWrite
	ownerResize
	ownerStop
)

// A route chooses a constant action; a browser cannot supply a method name.
// This does not bypass a future transport's required quota + exclusivity guard.
func (l *privateOwnerLease) allows(r *http.Request, action privateOwnerAction) bool {
	if l == nil || !l.consumed.Load() || !l.request.browser(r) || !l.live() {
		return false
	}
	c := l.request.challenge
	switch action {
	case ownerView, ownerInput:
		return c.Purpose == deviceidentity.CurrentDesktop || c.Purpose == deviceidentity.HostDesktop
	case ownerRead:
		return c.Purpose == deviceidentity.OwnerShell || c.Purpose == deviceidentity.HostShell
	case ownerWrite, ownerResize:
		return (c.Purpose == deviceidentity.OwnerShell || c.Purpose == deviceidentity.HostShell) && c.AllowInput
	case ownerStop:
		return true
	default:
		return false
	}
}

func (l *privateOwnerLease) desktop(r *http.Request) (ownerdesktop.Resource, ownerdesktop.Lease, bool) {
	if l == nil || (l.request.challenge.Purpose != deviceidentity.CurrentDesktop && l.request.challenge.Purpose != deviceidentity.HostDesktop) || !l.request.browser(r) || !l.live() || l.consumed.Load() {
		return ownerdesktop.Resource{}, ownerdesktop.Lease{}, false
	}
	c := l.request.challenge
	scope := ownerdesktop.Scope{UserID: c.OwnerID, Route: c.Route, ConnectionID: c.ConnectionID, BrowserID: c.BrowserID, GrantID: c.GrantID}
	resource := ownerdesktop.Resource{Enabled: true, OwnerID: c.OwnerID, Route: c.Route, ConnectionID: c.ConnectionID, VerifiedKey: append(ed25519.PublicKey(nil), l.request.key...)}
	grant := ownerdesktop.Lease{Scope: scope, Lifetime: l.lifetime, ExpiresAt: time.Unix(c.ExpiresAt, 0)}
	grant.Allowed = func(s ownerdesktop.Scope) bool { return s == scope && l.live() }
	grant.Consume = func(s ownerdesktop.Scope) bool {
		return s == scope && l.live() && l.consumed.CompareAndSwap(false, true)
	}
	return resource, grant, true
}

type privateOwnerShellLease struct {
	Lifetime    context.Context
	AllowWrite  bool
	OwnerActive func() bool
}

func (l *privateOwnerLease) shell(r *http.Request) (privateOwnerShellLease, bool) {
	if l == nil || (l.request.challenge.Purpose != deviceidentity.OwnerShell && l.request.challenge.Purpose != deviceidentity.HostShell) || !l.request.browser(r) || !l.live() ||
		!l.consumed.CompareAndSwap(false, true) {
		return privateOwnerShellLease{}, false
	}
	// The PTY may ask while holding an engine lock. Never block it on
	// server state. The revocation watcher cancels lifetime; the transport
	// must call allows for every owner operation as well.
	return privateOwnerShellLease{Lifetime: l.lifetime, AllowWrite: l.request.challenge.AllowInput,
		OwnerActive: func() bool { return l.lifetime.Err() == nil }}, true
}
