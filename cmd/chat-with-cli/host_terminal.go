package main

import (
	"errors"
	"flag"
	"net/url"
	"strings"

	"github.com/ifloppy/chat-with-cli/internal/agent"
	"github.com/ifloppy/chat-with-cli/internal/config"
	"github.com/ifloppy/chat-with-cli/internal/oauthserver"
)

type hostTerminalFlags struct {
	enabled      bool
	owner, route string
	localConfig  string
}

func addHostTerminalFlags(fs *flag.FlagSet, device bool) *hostTerminalFlags {
	f := new(hostTerminalFlags)
	fs.BoolVar(&f.enabled, "host-terminal", false, "allow owner-only full Linux account PTY requests (local confirmation by default)")
	fs.StringVar(&f.owner, "host-terminal-owner", "", "exact CWC account ID for host terminal requests")
	if !device {
		fs.StringVar(&f.route, "host-terminal-device", "", "owner terminal: one exact id/<device-id> enrollment")
	}
	return f
}
func (f *hostTerminalFlags) read(fs *flag.FlagSet, v config.Values, device bool) {
	prefix := "relay."
	if device {
		prefix = "agent."
	}
	if !flagWasSet(fs, "host-terminal") {
		f.enabled = v.Bool(false, prefix+"host_terminal")
	}
	if !flagWasSet(fs, "host-terminal-owner") {
		f.owner = v.String("", prefix+"host_terminal_owner")
	}
	if !device && !flagWasSet(fs, "host-terminal-device") {
		f.route = v.String("", "relay.host_terminal_device")
	}
}
func (f hostTerminalFlags) relay() oauthserver.HostTerminalConfig {
	return oauthserver.HostTerminalConfig{Enabled: f.enabled, OwnerID: f.owner, Route: f.route}
}
func (f hostTerminalFlags) device(c *agent.Client, mode, profile string, v config.Values, protected int) error {
	if !f.enabled {
		return nil
	}
	policy, ok := canonicalCapabilityProfile(profile)
	u, err := url.Parse(c.URL)
	if !ok || policy != "all" || mode != approvalConfigured || f.owner == "" || strings.TrimSpace(f.owner) != f.owner ||
		c.Identity == nil || c.Token != "" || c.DeviceID != c.Identity.ID() || err != nil || u.Scheme != "https" || u.Hostname() == "" ||
		strings.TrimSuffix(c.URL, "/") != "https://"+u.Host || protected != 0 || c.Engine == nil {
		return errors.New("explicit unrestricted owner account authorization required")
	}
	// The profile is a baseline. Do not silently override an individual
	// opt-out, including a false in a previously written configuration.
	for _, key := range []string{"agent.allow_exec", "agent.allow_file_write", "agent.allow_screen", "agent.allow_accessibility", "agent.allow_computer_use"} {
		if !v.Bool(true, key) {
			return errors.New("restricted device profile")
		}
	}
	provider, err := c.Engine.NewHostTerminalWithApproval(localApproval(f.localConfig, "terminal", c.URL, f.owner, c.DeviceID))
	if err != nil {
		return err
	}
	c.HostTerminal = &agent.HostTerminalConfig{OwnerID: f.owner, Provider: provider}
	return nil
}
