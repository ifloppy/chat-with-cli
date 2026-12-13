package oauthserver

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
)

// This policy has no HTTP routes. It checks the Relay side only; it cannot
// substitute for Agent opt-in, an isolated runtime or a per-service allowlist.
// Never fold these bits into shareAll: zero on a legacy share means full MCP.
type workbenchFeatures uint8

const (
	workbenchTerminal workbenchFeatures = 1 << 1
	workbenchDesktop  workbenchFeatures = 1 << 2
	workbenchKnown                      = workbenchTerminal | workbenchDesktop
)

type workbenchGrant struct {
	id, route, owner, recipient, shareID string
	issuer, acceptedBy                   string // browser session digests, never cookies
	features                             workbenchFeatures
	expires                              time.Time
}

// One process-local, replaceable grant per device and recipient. The server
// mutex guards both the grant and the existing account/share state. Neither
// restarting the Relay nor replacing an MCP share revives an old permit.
type workbenchAccess struct {
	server  *Server
	grants  map[string]workbenchGrant
	csrfKey []byte
}

func newWorkbenchAccess(s *Server) *workbenchAccess {
	return &workbenchAccess{server: s, grants: make(map[string]workbenchGrant), csrfKey: []byte(randomToken(32))}
}

const workbenchCSRFCookie = "cwc_workbench_csrf"

// A login gets one token per Relay process, stable even when two tabs first
// load at the same time. Never reuse an untrusted cookie as a form token.
func (a *workbenchAccess) csrfToken(handle string) string {
	mac := hmac.New(sha256.New, a.csrfKey)
	_, _ = mac.Write([]byte(handle))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// Callers must bound the form body before parsing, as for account actions.
// A bearer token, a session handle supplied by the client, or a GET is not
// sufficient to issue, accept, open or revoke access.
func (a *workbenchAccess) browser(r *http.Request) string {
	s := a.server
	if r == nil || r.Method != http.MethodPost {
		return ""
	}
	origins := r.Header.Values("Origin")
	if len(origins) != 1 || origins[0] != s.base.Scheme+"://"+s.base.Host ||
		len(r.PostForm["csrf_token"]) != 1 || len(r.Form["csrf_token"]) != 1 ||
		r.Form.Get("csrf_token") != r.PostForm.Get("csrf_token") || !doubleSubmitMatches(r, workbenchCSRFCookie) {
		return ""
	}
	handle := workbenchBrowserHandle(r)
	if handle == "" || len(r.CookiesNamed(workbenchCSRFCookie)) != 1 ||
		!hmac.Equal([]byte(r.PostForm.Get("csrf_token")), []byte(a.csrfToken(handle))) {
		return ""
	}
	return handle
}

func (a *workbenchAccess) userLocked(handle string, now time.Time) string {
	s := a.server
	rec, ok := s.sessions[handle]
	_, recovery := s.ephemeralSessions[handle]
	if handle == "" || !ok || recovery || rec.Expires <= now.Unix() || !s.activeUserLocked(rec.UserID) {
		return ""
	}
	return rec.UserID
}

func (a *workbenchAccess) liveLocked(g workbenchGrant, now time.Time) bool {
	s := a.server
	if s.cfg.Mode != ModePublic || s.persistenceFault || s.killSwitch || !s.agentEnabled ||
		g.owner == "" || g.recipient == "" || !now.Before(g.expires) ||
		a.userLocked(g.issuer, now) != g.owner || s.devices[g.route] != g.owner ||
		!s.deviceAccessLocked(g.recipient, g.route, "mcp", now) {
		return false
	}
	record := s.deviceRecords[g.route]
	pub, err := deviceidentity.DecodePublicKey(record.DevicePublicKey)
	if err != nil {
		return false
	}
	id, err := deviceidentity.IDFromPublicKey(pub)
	if err != nil || record.ID != id || record.OwnerID != g.owner || g.route != "id/"+id {
		return false
	}
	if g.owner != g.recipient {
		share := s.deviceShares[deviceShareKey(g.route, g.recipient)]
		if g.shareID == "" || share.ID != g.shareID || share.Route != g.route ||
			share.OwnerID != g.owner || share.RecipientID != g.recipient {
			return false
		}
	}
	return g.acceptedBy == "" || a.userLocked(g.acceptedBy, now) == g.recipient
}

func (a *workbenchAccess) invite(r *http.Request, route, recipient string, features workbenchFeatures, ttl time.Duration) string {
	if features == 0 || features&^workbenchKnown != 0 || ttl <= 0 || ttl > time.Hour {
		return ""
	}
	issuer := a.browser(r)
	s := a.server
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	key := deviceShareKey(route, recipient)
	g := workbenchGrant{route: route, owner: a.userLocked(issuer, now), issuer: issuer,
		recipient: recipient, features: features, expires: now.Add(ttl)}
	if recipient != g.owner {
		g.shareID = s.deviceShares[key].ID
	}
	if !a.liveLocked(g, now) {
		return ""
	}
	for k, previous := range a.grants {
		if !now.Before(previous.expires) {
			delete(a.grants, k)
		}
	}
	if _, exists := a.grants[key]; !exists && len(a.grants) >= maxDeviceShares {
		return ""
	}
	g.id = randomToken(24)
	a.grants[key] = g
	return g.id
}

func (a *workbenchAccess) accept(r *http.Request, route, id string, features workbenchFeatures) bool {
	handle := a.browser(r)
	a.server.mu.Lock()
	defer a.server.mu.Unlock()
	now := time.Now()
	key := deviceShareKey(route, a.userLocked(handle, now))
	g, ok := a.grants[key]
	if !ok || g.id != id || g.acceptedBy != "" || g.features != features || !a.liveLocked(g, now) {
		return false
	}
	g.acceptedBy = handle
	a.grants[key] = g
	return true
}

func (a *workbenchAccess) revoke(r *http.Request, route, recipient, id string) bool {
	handle := a.browser(r)
	a.server.mu.Lock()
	defer a.server.mu.Unlock()
	user := a.userLocked(handle, time.Now())
	key := deviceShareKey(route, recipient)
	g, ok := a.grants[key]
	if !ok || g.id != id || (user != g.owner && user != g.recipient) {
		return false
	}
	delete(a.grants, key)
	return true
}

// A permit binds one operation to the browser that accepted the invitation.
// A stream must recheck it before use and while idle; it is not a bearer token.
type workbenchPermit struct {
	grant        workbenchGrant
	feature      workbenchFeatures
	connectedAt  time.Time
	connectionID string
}

// Status comes from the authenticated Broker. Never invoke it under s.mu;
// a replacement Agent connection must not inherit an active permit.
func (a *workbenchAccess) connection(route string) (time.Time, string) {
	a.server.mu.Lock()
	provider := a.server.statusProvider
	a.server.mu.Unlock()
	if provider != nil {
		if d := provider()[route]; d.Device == route && d.Online {
			return d.ConnectedAt, d.ConnectionID
		}
	}
	return time.Time{}, ""
}

func (a *workbenchAccess) authorizedGrant(handle, route, id string, feature workbenchFeatures) (workbenchGrant, bool) {
	a.server.mu.Lock()
	defer a.server.mu.Unlock()
	now := time.Now()
	g, ok := a.grants[deviceShareKey(route, a.userLocked(handle, now))]
	return g, ok && g.id == id && g.acceptedBy == handle && g.allows(feature) && a.liveLocked(g, now)
}

func (a *workbenchAccess) authorize(r *http.Request, route, id string, feature workbenchFeatures) (workbenchPermit, bool) {
	handle := a.browser(r)
	if handle == "" {
		return workbenchPermit{}, false
	}
	// Reject unauthorized requests before consulting Agent status. This lookup
	// can take time and may snapshot every device. Recheck the grant afterward.
	g, ok := a.authorizedGrant(handle, route, id, feature)
	if !ok {
		return workbenchPermit{}, false
	}
	p := workbenchPermit{grant: g, feature: feature}
	p.connectedAt, p.connectionID = a.connection(route)
	if p.connectedAt.IsZero() || p.connectionID == "" || !a.permitGrantValid(p) {
		return workbenchPermit{}, false
	}
	return p, true
}

func (g workbenchGrant) allows(feature workbenchFeatures) bool {
	return (feature == workbenchTerminal || feature == workbenchDesktop) && g.features&feature != 0
}

func (a *workbenchAccess) permitGrantValid(p workbenchPermit) bool {
	g, ok := a.authorizedGrant(p.grant.acceptedBy, p.grant.route, p.grant.id, p.feature)
	return ok && g == p.grant
}

func (a *workbenchAccess) stillAllowed(p workbenchPermit) bool {
	if p.connectedAt.IsZero() || p.connectionID == "" || !a.permitGrantValid(p) {
		return false
	}
	at, id := a.connection(p.grant.route)
	return p.connectionID == id && p.connectedAt.Equal(at) && a.permitGrantValid(p)
}
