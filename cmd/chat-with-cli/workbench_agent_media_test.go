package main

import (
	"flag"
	"testing"

	"github.com/ifloppy/chat-with-cli/internal/agent"
	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
)

func TestWorkbenchDesktopAgentFlags(t *testing.T) {
	id, err := deviceidentity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	for _, enabled := range []bool{false, true} {
		fs := flag.NewFlagSet("media", flag.ContinueOnError)
		opts := addWorkbenchAgentFlags(fs)
		if enabled {
			if err := fs.Parse([]string{"--workbench-desktop"}); err != nil {
				t.Fatal(err)
			}
		}
		c := &agent.Client{Identity: id, DeviceID: id.ID()}
		err := opts.configure(fs, c, approvalConfigured, "", nil)
		if !enabled || err != nil {
			if len(c.Workbench) != 0 || (!enabled && err != nil) {
				t.Fatal("unexpected desktop activation or setup error")
			}
			continue
		}
		if len(c.Workbench) != 1 || c.Workbench[protocol.WorkbenchDesktop] == nil {
			t.Fatal("unexpected handlers")
		}
	}
}
