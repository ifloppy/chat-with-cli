package oauthserver

import (
	"errors"
	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
	"github.com/ifloppy/chat-with-cli/internal/relay"
	"net/http"
	"slices"
	"time"
)

const hostDesktopPath = "/account/host-desktop"

type HostDesktopConfig struct {
	Enabled                bool
	OwnerID, Route, Origin string
}

func (s *Server) RegisterHostDesktop(mux *http.ServeMux, b *relay.Broker, pin HostDesktopConfig) error {
	if !pin.Enabled {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	record := s.deviceRecords[pin.Route]
	key, err := deviceidentity.DecodePublicKey(record.DevicePublicKey)
	id, idErr := deviceidentity.IDFromPublicKey(key)
	if mux == nil || b == nil || s.hostDesktop.Enabled || s.cfg.Mode != ModePublic || !s.cfg.ModeConfigured || s.cfg.AllowLegacyUnboundAgents ||
		s.base.Scheme != "https" || pin.Origin != "https://"+s.base.Host || s.stateLease == nil || s.persistenceFault ||
		pin.OwnerID == "" || s.users[pin.OwnerID].ID != pin.OwnerID || s.devices[pin.Route] != pin.OwnerID || record.OwnerID != pin.OwnerID ||
		err != nil || idErr != nil || record.ID != id || pin.Route != "id/"+id || !s.deviceAccessLocked(pin.OwnerID, pin.Route, "agent:connect", time.Now()) {
		return errors.New("host desktop requires an explicitly pinned HTTPS site, active owner, and signed enrolled device")
	}
	h := &ownerDesktop{s: s, b: b, resource: privateOwnerResource{Enabled: true, OwnerID: pin.OwnerID, Route: pin.Route, Purpose: deviceidentity.HostDesktop, AllowInput: true}}
	s.hostDesktop = pin
	return h.register(mux, hostDesktopPath)
}

func (pin HostDesktopConfig) visible(userID string, d accountDeviceView) bool {
	return pin.Enabled && pin.OwnerID == userID && pin.Route == d.Route && d.Online && d.ProofBound && !d.Disabled && slices.Contains(d.Capabilities.Features, protocol.HostDesktopMethod)
}
