package oauthserver

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/authzctx"
)

const controlIdleTimeout = 5 * time.Minute

// Control mode is a durable device property. Lease holders and in-flight
// RPC counts exist only in memory. This is account-level coordination,
// not a lock on the local desktop or already-started background tasks.
type deviceControlState struct {
	Holder string
	Until  time.Time
	Active map[string]int
}
type DeviceControlView struct {
	Exclusive      bool
	Controller     string
	ControlExpires time.Time
	ControlBusy    bool
	CanRelease     bool
}

func (c *deviceControlState) activeCount() int {
	n := 0
	for _, count := range c.Active {
		n += count
	}
	return n
}
func (s *Server) pruneControlLocked(route string, now time.Time) *deviceControlState {
	c := s.deviceControls[route]
	if c == nil {
		return nil
	}
	if c.activeCount() == 0 && (c.Holder == "" || !c.Until.After(now) || !s.deviceRecords[route].ExclusiveControl || !s.deviceAccessLocked(c.Holder, route, "mcp", now)) {
		delete(s.deviceControls, route)
		return nil
	}
	return c
}
func (s *Server) controlViewLocked(route, userID string, now time.Time) DeviceControlView {
	v := DeviceControlView{Exclusive: s.deviceRecords[route].ExclusiveControl}
	c := s.pruneControlLocked(route, now)
	if c != nil && v.Exclusive {
		v.Controller = s.users[c.Holder].Username
		v.ControlExpires = c.Until
		v.ControlBusy = c.activeCount() > 0
		v.CanRelease = c.Holder == userID
	}
	return v
}
func (s *Server) setControlModeLocked(userID, route, value string) error {
	now := time.Now()
	if s.devices[route] != userID || !s.deviceAccessLocked(userID, route, "mcp", now) {
		return errInvalidAdminAction
	}
	if value != "exclusive" && value != "concurrent" {
		return errInvalidAdminAction
	}
	record := s.ensureDeviceRecordLocked(route, userID)
	exclusive := value == "exclusive"
	if record.ExclusiveControl == exclusive {
		return nil
	}
	if c := s.pruneControlLocked(route, now); c != nil && c.activeCount() > 0 {
		return errors.New("device has in-flight calls; retry when they finish")
	}
	record.ExclusiveControl = exclusive
	s.deviceRecords[route] = record
	delete(s.deviceControls, route)
	return nil
}
func (s *Server) controlActionLocked(userID, route, action string) error {
	now := time.Now()
	if !s.deviceAccessLocked(userID, route, "mcp", now) || !s.deviceRecords[route].ExclusiveControl {
		return errInvalidAdminAction
	}
	c := s.pruneControlLocked(route, now)
	switch action {
	case "release-device-control":
		if c == nil || c.Holder != userID {
			return errInvalidAdminAction
		}
		if c.activeCount() > 0 {
			return errors.New("device has in-flight calls; retry when they finish")
		}
		delete(s.deviceControls, route)
	case "take-device-control":
		if s.devices[route] != userID {
			return errInvalidAdminAction
		}
		if c != nil && c.activeCount() > 0 && c.Holder != userID {
			return errors.New("previous controller has in-flight calls; retry when they finish")
		}
		if c == nil {
			c = &deviceControlState{Active: map[string]int{}}
			s.deviceControls[route] = c
		}
		c.Holder = userID
		c.Until = now.Add(controlIdleTimeout)
	default:
		return errInvalidAdminAction
	}
	return nil
}

// BeginDeviceCall is the shared authorization entry for both account and
// device-pinned MCP endpoints, called at the Broker immediately before RPC
// dispatch. All in-flight calls are tracked even in concurrent mode so that
// switching to exclusive mode cannot silently overlap existing calls.
func (s *Server) BeginDeviceCall(ctx context.Context, route, method string) (context.Context, func(), error) {
	userID, ok := authzctx.UserID(ctx)
	if !ok || !authzctx.Allowed(ctx) {
		return ctx, nil, errors.New("authenticated device caller required")
	}
	now := time.Now()
	s.mu.Lock()
	if !s.brokerCallAllowedLocked(ctx, userID, route, method, now) {
		s.mu.Unlock()
		return ctx, nil, errors.New("device or shared tool permission denied")
	}
	if !s.deviceCallQuotaAllowedLocked(ctx, route) {
		s.mu.Unlock()
		return ctx, nil, errors.New("device owner quota exhausted or request billing route unavailable")
	}
	grantID := ""
	if s.devices[route] != userID {
		grantID = s.deviceShares[deviceShareKey(route, userID)].ID
	}
	c := s.pruneControlLocked(route, now)
	if c == nil {
		c = &deviceControlState{Active: map[string]int{}}
		s.deviceControls[route] = c
	}
	if s.deviceRecords[route].ExclusiveControl {
		if c.Holder != "" && c.Holder != userID {
			s.mu.Unlock()
			return ctx, nil, fmt.Errorf("device exclusive control is held by another account; wait for release or ask the owner to take control")
		}
		for id, count := range c.Active {
			if id != userID && count > 0 {
				s.mu.Unlock()
				return ctx, nil, errors.New("another account has an in-flight call")
			}
		}
		c.Holder = userID
		c.Until = now.Add(controlIdleTimeout)
	}
	c.Active[userID]++
	s.mu.Unlock()
	var once sync.Once
	finish := func() {
		once.Do(func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			c.Active[userID]--
			if c.Active[userID] <= 0 {
				delete(c.Active, userID)
			}
			if s.deviceControls[route] == c {
				if s.deviceRecords[route].ExclusiveControl && c.Holder == userID {
					c.Until = time.Now().Add(controlIdleTimeout)
				}
				s.pruneControlLocked(route, time.Now())
			}
		})
	}
	guarded := authzctx.WithChecker(ctx, func() bool {
		if !authzctx.Allowed(ctx) {
			return false
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if !s.brokerCallAllowedLocked(ctx, userID, route, method, time.Now()) {
			return false
		}
		if grantID != "" && s.deviceShares[deviceShareKey(route, userID)].ID != grantID {
			return false
		}
		return !s.deviceRecords[route].ExclusiveControl || (s.deviceControls[route] == c && c.Holder == userID)
	})
	return guarded, finish, nil
}
