package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"runtime"

	"github.com/ifloppy/chat-with-cli/internal/agent"
	"github.com/ifloppy/chat-with-cli/internal/config"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
	"github.com/ifloppy/chat-with-cli/internal/workbenchterm"
)

// Record profile consent separately from user overrides. An old "all" is
// not consent, and dropping back to read-only cannot inherit a generated true.
const workbenchProfileKey = "agent.workbench_profile_defaults"

type workbenchFeature struct {
	flag, key string
	on        *bool
	method    protocol.WorkbenchMethod
	open      func() (protocol.WorkbenchHandler, error)
}

type workbenchAgentOptions []workbenchFeature

func addWorkbenchAgentFlags(fs *flag.FlagSet) workbenchAgentOptions {
	return workbenchAgentOptions{
		{"workbench-terminal", "agent.workbench_terminal",
			fs.Bool("workbench-terminal", false, "offer an isolated Linux terminal (defaults on for a new All selection; =false to disable)"),
			protocol.WorkbenchTerminal, newWorkbenchTerminal},
		{"workbench-desktop", "agent.workbench_desktop",
			fs.Bool("workbench-desktop", false, "offer an isolated KWrite/KCalc display, never the host desktop (defaults on for a new All selection; =false to disable)"),
			protocol.WorkbenchDesktop, newWorkbenchDesktop},
	}
}

func workbenchPlatform() bool {
	return runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64")
}

func (opts workbenchAgentOptions) save(fs *flag.FlagSet, old config.Values, next map[string]any, selected bool) {
	if workbenchPlatform() && next["agent.profile"] == "all" && (selected || old.Bool(false, workbenchProfileKey)) {
		next[workbenchProfileKey] = true
	}
	for _, f := range opts {
		if flagWasSet(fs, f.flag) {
			next[f.key] = *f.on
		} else if _, present := old.Raw(f.key); present {
			next[f.key] = old.Bool(false, f.key)
		}
	}
}

// CLI overrides TOML; a present false (or invalid value) is not omission.
// Only an explicit runtime --profile all or saved consent supplies defaults.
func (f workbenchFeature) enabled(fs *flag.FlagSet, v config.Values, profile string) bool {
	if flagWasSet(fs, f.flag) {
		return *f.on
	}
	if _, present := v.Raw(f.key); present {
		return v.Bool(false, f.key)
	}
	p, _ := canonicalCapabilityProfile(profile)
	return p == "all" && (flagWasSet(fs, "profile") || v.Bool(false, workbenchProfileKey))
}

func (opts workbenchAgentOptions) configure(fs *flag.FlagSet, c *agent.Client, mode, profile string, v config.Values) error {
	handlers := make(protocol.WorkbenchHandlers)
	for _, f := range opts {
		if !f.enabled(fs, v, profile) {
			continue
		}
		var err error
		var handler protocol.WorkbenchHandler
		switch {
		case c == nil || c.Identity == nil || c.DeviceID != c.Identity.ID() || c.Token != "" || mode != approvalConfigured:
			err = errors.New("workbench requires an enrolled Ed25519 device using OAuth and --approval-mode=configured")
		case !workbenchPlatform():
			err = errors.New("workbench requires a supported Linux workstation")
		default:
			handler, err = f.open()
		}
		if err != nil {
			if flagWasSet(fs, f.flag) {
				return err // Keep explicit start requests strict.
			}
			log.Printf("Skipping %s: %v", f.flag, err)
			continue // A missing optional provider must not block the Agent.
		}
		handlers[f.method] = handler
		log.Printf("Offering %s for separate browser invitations; disable with --%s=false", f.flag, f.flag)
	}
	if c != nil {
		c.Workbench = handlers
	}
	return nil
}

func newWorkbenchTerminal() (protocol.WorkbenchHandler, error) {
	runner, err := workbenchterm.NewLinuxRunner()
	if err != nil {
		return nil, fmt.Errorf("isolated terminal unavailable: %w", err)
	}
	if err := probeWorkbenchIsolation(false); err != nil {
		return nil, err
	}
	return workbenchterm.NewService(runner).Handle, nil
}
