package main

import (
	"errors"
	"flag"
	"fmt"

	"github.com/ifloppy/chat-with-cli/internal/agent"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
	"github.com/ifloppy/chat-with-cli/internal/workbenchterm"
)

// Workbench enrollment is a separate, explicit Agent command-line choice.
// No existing profile, ambient token, or service configuration enables it.
func addWorkbenchAgentFlags(fs *flag.FlagSet) func(*agent.Client, string) error {
	terminal := fs.Bool("workbench-terminal", false, "offer an isolated temporary Linux terminal to explicit workbench invitations (no host mounts or network)")
	media := addWorkbenchMediaFlags(fs)
	return func(c *agent.Client, mode string) error {
		handlers := make(protocol.WorkbenchHandlers)
		if err := media(handlers); err != nil {
			return err
		}
		if !*terminal && len(handlers) == 0 {
			return nil
		}
		if c == nil || c.Identity == nil || c.DeviceID != c.Identity.ID() || c.Token != "" || mode != approvalConfigured {
			return errors.New("workbench requires an enrolled Ed25519 device using OAuth and --approval-mode=configured")
		}
		if *terminal {
			runner, err := workbenchterm.NewLinuxRunner()
			if err != nil {
				return fmt.Errorf("isolated terminal unavailable: %w", err)
			}
			handlers[protocol.WorkbenchTerminal] = workbenchterm.NewService(runner).Handle
		}
		c.Workbench = handlers
		return nil
	}
}
