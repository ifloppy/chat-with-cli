package main

import (
	"errors"
	"flag"
	"net/url"
	"strings"

	"github.com/ifloppy/chat-with-cli/internal/agent"
	"github.com/ifloppy/chat-with-cli/internal/oauthserver"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
)

// Explicit process flags only. No account, profile, TOML or workbench grant
// enables this path. Never silently replace or restart an ordinary Agent.
type privateDesktopFlags struct {
	enabled      bool
	owner, route string
}

func (o *privateDesktopFlags) flags(fs *flag.FlagSet, device bool) {
	fs.BoolVar(&o.enabled, "private-desktop", false, "one exclusive owner-only current-desktop connection on a dedicated private HTTPS Relay (no other Agent actions)")
	fs.StringVar(&o.owner, "private-desktop-owner", "", "exact private owner ID for the current desktop")
	if !device {
		fs.StringVar(&o.route, "private-desktop-device", "", "enrolled id/<device-id> for the owner-only current desktop")
	}
}

func (o privateDesktopFlags) valid(origin string) bool {
	u, err := url.Parse(origin)
	community, _ := url.Parse(defaultPublicRelayURL)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && strings.TrimSuffix(origin, "/") == "https://"+u.Host &&
		!strings.EqualFold(strings.TrimRight(u.Hostname(), "."), community.Hostname()) && o.owner != "" && strings.TrimSpace(o.owner) == o.owner
}

func (o privateDesktopFlags) relay(origin, mode string, pinned, legacy bool) (oauthserver.PrivateDesktopConfig, error) {
	empty := oauthserver.PrivateDesktopConfig{}
	if !o.enabled {
		return empty, nil
	}
	id, ok := protocol.NormalizeDeviceID(strings.TrimPrefix(o.route, "id/"))
	if !o.valid(origin) || mode != oauthserver.ModePrivate || !pinned || legacy || !ok || o.route != "id/"+id {
		return empty, errors.New("private desktop requires a dedicated private HTTPS origin, explicit private mode, enrolled device and owner; no legacy credentials")
	}
	return oauthserver.PrivateDesktopConfig{Enabled: true, OwnerID: o.owner, Route: o.route}, nil
}

func (o privateDesktopFlags) device(c *agent.Client, mode, profile string) error {
	if !o.enabled {
		return nil
	}
	if c == nil || c.Engine == nil {
		return errors.New("private desktop requires a device")
	}
	cfg := c.Engine.Config()
	canonical, _ := canonicalCapabilityProfile(profile)
	if !o.valid(c.URL) || !workbenchPlatform() || mode != approvalConfigured || canonical == "all" || c.Token != "" ||
		c.Identity == nil || c.DeviceID != c.Identity.ID() || !cfg.AllowComputerControl || !cfg.AllowScreen || strings.TrimSpace(cfg.KillSwitchPath) == "" ||
		len(c.Workbench) > 0 || c.PrivateTerminal != nil {
		return errors.New("private desktop requires a dedicated private HTTPS Relay, signed Linux Agent, exact owner, configured computer-use and kill switch; disable All, private terminal and workbench")
	}
	c.PrivateDesktop = &agent.PrivateDesktopConfig{OwnerID: o.owner}
	return nil
}
