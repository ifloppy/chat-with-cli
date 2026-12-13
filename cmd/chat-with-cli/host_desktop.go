package main

import (
	"errors"
	"flag"
	"github.com/ifloppy/chat-with-cli/internal/agent"
	"github.com/ifloppy/chat-with-cli/internal/config"
	"github.com/ifloppy/chat-with-cli/internal/oauthserver"
	"net/url"
	"strings"
)

type hostDesktopFlags struct {
	enabled              bool
	owner, origin, route string
	localConfig          string
}

func addHostDesktopFlags(fs *flag.FlagSet, device bool) *hostDesktopFlags {
	f := new(hostDesktopFlags)
	fs.BoolVar(&f.enabled, "host-desktop", false, "allow owner-only current Wayland desktop requests (local confirmation by default; system screen selection required)")
	fs.StringVar(&f.origin, "host-desktop-origin", "", "literal trusted HTTPS site, including any port")
	fs.StringVar(&f.owner, "host-desktop-owner", "", "exact CWC owner account ID for current desktop")
	if !device {
		fs.StringVar(&f.route, "host-desktop-device", "", "single enrolled id/<device-id> for current desktop requests")
	}
	return f
}
func (f *hostDesktopFlags) read(fs *flag.FlagSet, v config.Values, device bool) {
	prefix := "relay."
	if device {
		prefix = "agent."
	}
	if !flagWasSet(fs, "host-desktop") {
		f.enabled = v.Bool(false, prefix+"host_desktop")
	}
	if !flagWasSet(fs, "host-desktop-owner") {
		f.owner = v.String("", prefix+"host_desktop_owner")
	}
	if !flagWasSet(fs, "host-desktop-origin") {
		f.origin = v.String("", prefix+"host_desktop_origin")
	}
	if !device && !flagWasSet(fs, "host-desktop-device") {
		f.route = v.String("", "relay.host_desktop_device")
	}
}
func (f hostDesktopFlags) relay() oauthserver.HostDesktopConfig {
	return oauthserver.HostDesktopConfig{Enabled: f.enabled, OwnerID: f.owner, Origin: f.origin, Route: f.route}
}
func (f hostDesktopFlags) device(c *agent.Client, mode, profile string, v config.Values) error {
	if !f.enabled {
		return nil
	}
	u, err := url.Parse(f.origin)
	policy, ok := canonicalCapabilityProfile(profile)
	if !workbenchPlatform() || !ok || (policy != "all" && policy != "desktop-computer-use") || mode != approvalConfigured ||
		c == nil || c.Engine == nil || c.Token != "" || c.Identity == nil || c.DeviceID != c.Identity.ID() ||
		c.PrivateDesktop != nil || c.PrivateTerminal != nil || c.HostTerminal != nil && c.HostTerminal.OwnerID != f.owner ||
		err != nil || u.Hostname() == "" || u.Scheme != "https" || f.origin != "https://"+u.Host || strings.TrimSuffix(c.URL, "/") != f.origin ||
		f.owner == "" || strings.TrimSpace(f.owner) != f.owner || !c.Engine.Config().AllowScreen || !c.Engine.Config().AllowComputerControl ||
		strings.TrimSpace(c.Engine.Config().KillSwitchPath) == "" || !v.Bool(true, "agent.allow_screen") || !v.Bool(true, "agent.allow_computer_use") {
		return errors.New("host desktop requires separate trusted site and owner pins, signed configured Linux desktop access and a stop file")
	}
	c.HostDesktop = &agent.HostDesktopConfig{OwnerID: f.owner, Origin: f.origin, AutoApprove: localApproval(f.localConfig, "desktop", f.origin, f.owner, c.DeviceID)}
	return nil
}
