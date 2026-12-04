package oauthserver

import (
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	maxDeviceShares       = 16384
	maxSharesPerDevice    = 32
	maxSharesPerRecipient = 64
	maxSharesPerOwner     = 256
	maxShareDurationHours = 87600
	shareInviteLifetime   = 7 * 24 * time.Hour
)

// The map is keyed by device route + recipient ID, not by a mutable username.
// A fresh random ID distinguishes separate invitations to the same person.
type deviceShare struct {
	ID            string           `json:"id"`
	Route         string           `json:"route"`
	OwnerID       string           `json:"owner_id"`
	RecipientID   string           `json:"recipient_id"`
	CreatedAt     int64            `json:"created_at"`
	InviteExpires int64            `json:"invite_expires"`
	DurationHours int64            `json:"duration_hours"`
	AcceptedAt    int64            `json:"accepted_at,omitempty"`
	ExpiresAt     int64            `json:"expires_at,omitempty"`
	Permissions   sharePermissions `json:"permissions,omitempty"`
}

func deviceShareKey(route, recipient string) string { return route + "\x00" + recipient }
func (g deviceShare) pending() bool                 { return g.AcceptedAt == 0 }
func (g deviceShare) live(now time.Time) bool {
	if g.pending() {
		return g.InviteExpires > now.Unix()
	}
	return g.ExpiresAt == 0 || g.ExpiresAt > now.Unix()
}
func validateDiskDeviceShares(state *diskState) error {
	if len(state.DeviceShares) > maxDeviceShares {
		return errors.New("too many persisted device shares")
	}
	ids := map[string]bool{}
	for key, g := range state.DeviceShares {
		if key != deviceShareKey(g.Route, g.RecipientID) || !validateDeviceRoute(g.Route) || g.ID == "" || ids[g.ID] ||
			g.OwnerID == g.RecipientID || state.Devices[g.Route] != g.OwnerID || g.OwnerID == "" ||
			state.Users[g.OwnerID].ID != g.OwnerID || state.Users[g.RecipientID].ID != g.RecipientID || g.RecipientID == "" ||
			g.CreatedAt <= 0 || g.InviteExpires != g.CreatedAt+int64(shareInviteLifetime/time.Second) ||
			g.DurationHours < 0 || g.DurationHours > maxShareDurationHours || g.Permissions&^shareAll != 0 ||
			(g.pending() && g.ExpiresAt != 0) || (!g.pending() && (g.AcceptedAt < g.CreatedAt || g.AcceptedAt >= g.InviteExpires ||
			(g.DurationHours == 0 && g.ExpiresAt != 0) || (g.DurationHours > 0 && g.ExpiresAt != g.AcceptedAt+g.DurationHours*3600))) {
			return fmt.Errorf("invalid persisted device share for route %q", g.Route)
		}
		ids[g.ID] = true
	}
	return nil
}
func (s *Server) shareValidLocked(g deviceShare, now time.Time) bool {
	return s.cfg.Mode == ModePublic && s.devices[g.Route] == g.OwnerID && !s.retiredDevices[g.Route] &&
		s.activeUserLocked(g.OwnerID) && s.activeUserLocked(g.RecipientID) && g.live(now)
}
func (s *Server) hasAcceptedShareLocked(userID, route string, now time.Time) bool {
	g, ok := s.deviceShares[deviceShareKey(route, userID)]
	return ok && !g.pending() && s.shareValidLocked(g, now)
}

// Agent credentials and device ownership never derive from a share.
func (s *Server) deviceAccessLocked(userID, route, scope string, now time.Time) bool {
	owner := s.devices[route]
	if owner == "" || !s.activeUserLocked(owner) || !s.activeUserLocked(userID) || s.disabledDevices[route] || s.retiredDevices[route] {
		return false
	}
	if rec, ok := s.deviceRecords[route]; ok && (rec.Disabled || (rec.OwnerID != "" && rec.OwnerID != owner)) {
		return false
	}
	if owner == userID {
		return scope == "mcp" || scope == "agent:connect"
	}
	return scope == "mcp" && s.hasAcceptedShareLocked(userID, route, now)
}
func (s *Server) cleanupDeviceSharesLocked(now time.Time) {
	for key, g := range s.deviceShares {
		if !s.shareValidLocked(g, now) {
			delete(s.deviceShares, key)
		}
	}
}
func (s *Server) findShareLocked(id string) (string, deviceShare, bool) {
	for key, g := range s.deviceShares {
		if g.ID == id {
			return key, g, true
		}
	}
	return "", deviceShare{}, false
}

// Explicit revocation also removes all recipient device-pinned token families
// and pending authorization codes. Account-level tokens remain usable for
// other devices, but cannot resolve this route after revocation.
func (s *Server) removeShareLocked(key string, g deviceShare) {
	delete(s.deviceShares, key)
	resource := s.absolute("/mcp/" + g.Route)
	families := map[string]bool{}
	for k, r := range s.access {
		if r.UserID == g.RecipientID && r.Resource == resource {
			families[r.Family] = true
			delete(s.access, k)
		}
	}
	for k, r := range s.refresh {
		if r.UserID == g.RecipientID && r.Resource == resource {
			families[r.Family] = true
			delete(s.refresh, k)
		}
	}
	for k, r := range s.refreshUsed {
		if r.UserID == g.RecipientID && r.Resource == resource {
			families[r.Family] = true
			delete(s.refreshUsed, k)
		}
	}
	for f := range families {
		s.revokeFamilyLocked(f)
	}
	for k, r := range s.codes {
		if r.UserID == g.RecipientID && r.Resource == resource {
			delete(s.codes, k)
		}
	}
	for k, r := range s.pending {
		if r.UserID == g.RecipientID && r.Resource == resource {
			delete(s.pending, k)
		}
	}
}
func (s *Server) applyDeviceShareActionLocked(action, target, value string, current User, r *http.Request) error {
	now := time.Now()
	s.cleanupLocked(now)
	switch action {
	case "invite-device-share":
		if s.cfg.Mode != ModePublic || s.devices[target] != current.ID || !s.deviceAccessLocked(current.ID, target, "mcp", now) {
			return errors.New("only an active device owner can invite another account in public mode")
		}
		normalized, ok := normalizeUsername(value)
		recipient := s.usernames[normalized]
		if !ok || recipient == current.ID || !s.activeUserLocked(recipient) {
			return errors.New("recipient must be another active CWC account")
		}
		duration, err := strconv.ParseInt(strings.TrimSpace(r.PostForm.Get("duration_hours")), 10, 64)
		if err != nil || duration < 0 || duration > maxShareDurationHours {
			return errors.New("duration must be 0 (never expires) or 1 to 87600 hours")
		}
		permissions, err := parseSharePermissions(r.PostForm)
		if err != nil {
			return err
		}
		key := deviceShareKey(target, recipient)
		if _, ok := s.deviceShares[key]; ok {
			return errors.New("an invitation or grant already exists; revoke it before creating another")
		}
		perDevice, perRecipient, perOwner := 0, 0, 0
		for _, g := range s.deviceShares {
			if g.Route == target {
				perDevice++
			}
			if g.RecipientID == recipient {
				perRecipient++
			}
			if g.OwnerID == current.ID {
				perOwner++
			}
		}
		if len(s.deviceShares) >= maxDeviceShares || perDevice >= maxSharesPerDevice || perRecipient >= maxSharesPerRecipient || perOwner >= maxSharesPerOwner {
			return errors.New("device sharing capacity reached")
		}
		s.deviceShares[key] = deviceShare{ID: randomToken(24), Route: target, OwnerID: current.ID, RecipientID: recipient, CreatedAt: now.Unix(), InviteExpires: now.Add(shareInviteLifetime).Unix(), DurationHours: duration, Permissions: permissions}
		target = target + " / " + recipient
	case "accept-device-share", "decline-device-share", "revoke-device-share":
		key, g, ok := s.findShareLocked(target)
		if !ok {
			return errors.New("invitation or share not found")
		}
		switch action {
		case "accept-device-share":
			if g.RecipientID != current.ID || !g.pending() || !s.shareValidLocked(g, now) || !s.deviceAccessLocked(g.OwnerID, g.Route, "mcp", now) {
				return errors.New("invitation is no longer available")
			}
			g.AcceptedAt = now.Unix()
			if g.DurationHours > 0 {
				g.ExpiresAt = g.AcceptedAt + g.DurationHours*3600
			}
			s.deviceShares[key] = g
		case "decline-device-share":
			if g.RecipientID != current.ID || !g.pending() {
				return errInvalidAdminAction
			}
			s.removeShareLocked(key, g)
		case "revoke-device-share":
			if g.OwnerID != current.ID && g.RecipientID != current.ID {
				return errInvalidAdminAction
			}
			s.removeShareLocked(key, g)
		}
		target = g.Route + " / " + g.RecipientID
	default:
		return errInvalidAdminAction
	}
	s.recordSecurityLocked(SecurityEvent{Event: "account_" + action, User: current.Username, Device: target, RemoteIP: requestIP(r, s.trustedProxies), Success: true})
	return nil
}

type accountShareView struct {
	Selector, Alias string
	Permissions     []string
	DeviceControlView
	ID, Route, Device, Owner, Recipient, MCPURL string
	Incoming, Pending, Enabled                  bool
	DurationHours                               int64
	InviteExpires, ExpiresAt                    time.Time
}

func (s *Server) accountSharesLocked(userID string, now time.Time) []accountShareView {
	result := []accountShareView{}
	for _, g := range s.deviceShares {
		if g.OwnerID != userID && g.RecipientID != userID {
			continue
		}
		if !s.shareValidLocked(g, now) {
			continue
		}
		name := s.deviceRecords[g.Route].DisplayName
		if name == "" {
			name = g.Route
		}
		ref := s.users[userID].DeviceSelectors[g.Route]
		v := accountShareView{Selector: ref.selector(g.Route), Alias: ref.Alias, Permissions: g.permissionLabels(), DeviceControlView: s.controlViewLocked(g.Route, userID, now), ID: g.ID, Route: g.Route, Device: name, Owner: s.users[g.OwnerID].Username, Recipient: s.users[g.RecipientID].Username, Incoming: g.RecipientID == userID, Pending: g.pending(), DurationHours: g.DurationHours, InviteExpires: time.Unix(g.InviteExpires, 0), Enabled: s.resourceOwnedByUserLocked(g.RecipientID, s.absolute("/mcp/"+g.Route), "mcp")}
		if !g.pending() {
			v.MCPURL = s.absolute("/mcp/" + g.Route)
		}
		if g.ExpiresAt > 0 {
			v.ExpiresAt = time.Unix(g.ExpiresAt, 0)
		}
		result = append(result, v)
	}
	sort.Slice(result, func(i, j int) bool {
		a, b := result[i], result[j]
		if a.Pending != b.Pending {
			return a.Pending
		}
		if a.Device != b.Device {
			return a.Device < b.Device
		}
		return a.ID < b.ID
	})
	return result
}
