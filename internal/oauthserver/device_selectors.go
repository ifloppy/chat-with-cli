package oauthserver

import (
	"errors"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Account-local references are durable, copy-on-write, and never recycled.
// Reserved prefixes avoid collisions with legacy device names and UUID routes.
type accountDeviceSelector struct {
	Number uint64 `json:"number"`
	Alias  string `json:"alias,omitempty"`
}

func (r accountDeviceSelector) selector(route string) string {
	if r.Number == 0 {
		return route
	}
	return "d/" + strconv.FormatUint(r.Number, 10)
}

var accountAliasPattern = regexp.MustCompile("^[A-Za-z][A-Za-z0-9_-]{0,31}$")

func (s *Server) accountVisibleDeviceLocked(userID, route string) bool {
	owner := s.devices[route]
	return owner != "" && (owner == userID || s.hasAcceptedShareLocked(userID, route, time.Now()))
}

// Allocate only on inventory reads, including disabled devices. Keep tombstones
// after retirement or revoked sharing; never point an old short ID elsewhere.
func (s *Server) allocateAccountSelectorsLocked(userID string) bool {
	user, ok := s.users[userID]
	if !ok || user.Disabled {
		return false
	}
	var missing []string
	var max uint64
	for _, ref := range user.DeviceSelectors {
		if ref.Number > max {
			max = ref.Number
		}
	}
	for route := range s.devices {
		if s.accountVisibleDeviceLocked(userID, route) && user.DeviceSelectors[route].Number == 0 {
			missing = append(missing, route)
		}
	}
	if len(missing) == 0 {
		return false
	}
	sort.Strings(missing)
	user.DeviceSelectors = cloneMap(user.DeviceSelectors)
	for _, route := range missing {
		max++
		if max == 0 {
			return false
		}
		user.DeviceSelectors[route] = accountDeviceSelector{Number: max}
	}
	s.users[userID] = user
	return true
}

func (s *Server) ensureAccountSelectorsLocked(userID string) {
	if s.persistenceFault {
		return
	}
	// The user record uses copy-on-write, preserving the old map for rollback.
	old := s.users[userID]
	if s.allocateAccountSelectorsLocked(userID) {
		if err := s.saveLocked(); err != nil {
			s.users[userID] = old
		}
	}
}

func (s *Server) setAccountAliasLocked(userID, route, alias string) error {
	if !s.accountVisibleDeviceLocked(userID, route) {
		return errUnknownDevice
	}
	alias = strings.ToLower(strings.TrimSpace(alias))
	if alias != "" && !accountAliasPattern.MatchString(alias) {
		return errors.New("alias must be 1–32 ASCII letters, digits, underscores or hyphens, beginning with a letter")
	}
	s.allocateAccountSelectorsLocked(userID)
	user := s.users[userID]
	for other, ref := range user.DeviceSelectors {
		if other != route && alias != "" && strings.EqualFold(ref.Alias, alias) {
			return errors.New("alias is already reserved in this account")
		}
	}
	ref := user.DeviceSelectors[route]
	if ref.Number == 0 {
		return errors.New("device selector unavailable")
	}
	ref.Alias = alias
	user.DeviceSelectors = cloneMap(user.DeviceSelectors)
	user.DeviceSelectors[route] = ref
	s.users[userID] = user
	return nil
}
