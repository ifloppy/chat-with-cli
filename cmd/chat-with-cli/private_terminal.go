package main

import (
	"context"
	"errors"
	"flag"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/ifloppy/chat-with-cli/internal/agent"
	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"github.com/ifloppy/chat-with-cli/internal/oauthserver"
)

// These are explicit process flags, deliberately not saved by setup or
// inferred from All. Neither the workbench nor a share can enable them.
type privateTerminalFlags struct {
	enabled, write     bool
	owner, route, root string
}

func (o *privateTerminalFlags) flags(fs *flag.FlagSet, device bool) {
	fs.BoolVar(&o.enabled, "private-terminal", false, "opt into private owner-only project terminals (independent device confirmation on every session)")
	fs.StringVar(&o.owner, "private-terminal-owner", "", "exact private owner account ID; never a share or username")
	fs.BoolVar(&o.write, "private-terminal-write", false, "allow project file changes only if both endpoints opt in and the local profile permits them")
	if device {
		fs.StringVar(&o.root, "private-terminal-root", "", "absolute approved project directory on this device (requires Linux Landlock and an interactive local TTY)")
	} else {
		fs.StringVar(&o.route, "private-terminal-device", "", "immutable enrolled id/<device-id> route for this owner")
	}
}

func (o privateTerminalFlags) validateOrigin(origin string) error {
	u, err := url.Parse(origin)
	community, _ := url.Parse(defaultPublicRelayURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || strings.TrimSuffix(origin, "/") != "https://"+u.Host ||
		strings.EqualFold(strings.TrimSuffix(u.Hostname(), "."), community.Hostname()) || o.owner == "" || strings.TrimSpace(o.owner) != o.owner {
		return errors.New("private terminal requires a dedicated private HTTPS origin and --private-terminal-owner=<account-id>")
	}
	return nil
}

func (o privateTerminalFlags) relay(origin, mode string, pinned, legacy bool) (oauthserver.PrivateTerminalConfig, error) {
	empty := oauthserver.PrivateTerminalConfig{}
	if !o.enabled {
		return empty, nil
	}
	if err := o.validateOrigin(origin); err != nil {
		return empty, err
	}
	if mode != oauthserver.ModePrivate || !pinned || legacy || !strings.HasPrefix(o.route, "id/") || len(o.route) <= 3 {
		return empty, errors.New("private terminal requires pinned private mode, an enrolled device route and no legacy authentication")
	}
	return oauthserver.PrivateTerminalConfig{Enabled: true, OwnerID: o.owner, Route: o.route, ProjectWrite: o.write}, nil
}

func (o privateTerminalFlags) device(c *agent.Client, mode, profile string) error {
	if !o.enabled {
		return nil
	}
	if err := o.validateOrigin(c.URL); err != nil {
		return err
	}
	cfg := c.Engine.Config()
	root, err := c.Engine.ResolvePath(o.root)
	canonical, _ := canonicalCapabilityProfile(profile)
	if !workbenchPlatform() || mode != approvalConfigured || canonical == "all" || c.Token != "" || c.Identity == nil || c.DeviceID != c.Identity.ID() ||
		err != nil || !filepath.IsAbs(o.root) || root != o.root || !cfg.AllowExec || cfg.ExecSandbox != "landlock" ||
		len(cfg.RedactLineTerms) != 0 || o.write && !cfg.AllowFileWrite {
		return errors.New("private terminal requires configured approval, signed OAuth, a Linux Landlock execution profile, a canonical permitted root, no line redaction and matching write policy")
	}
	if err := c.Engine.ValidateExecConfiguration(); err != nil {
		return err
	}
	if !privateTTYAvailable() {
		return errors.New("private terminal requires foreground local TTY confirmation; no approval is delegated to the browser")
	}
	c.PrivateTerminal = &agent.PrivateTerminalConfig{Root: o.root, OwnerID: o.owner, AllowProjectWrite: o.write,
		Confirm: func(ctx context.Context, ch deviceidentity.OwnerChallenge) bool {
			return confirmPrivateTTY(ctx, ch, o.root)
		}}
	return nil
}
