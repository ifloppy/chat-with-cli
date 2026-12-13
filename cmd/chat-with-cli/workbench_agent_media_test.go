package main

import (
	"flag"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
	"testing"
)

func TestWorkbenchDesktopAgentFlags(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		fs := flag.NewFlagSet("media", flag.ContinueOnError)
		configure := addWorkbenchMediaFlags(fs)
		if enabled {
			if err := fs.Parse([]string{"--workbench-desktop"}); err != nil {
				t.Fatal(err)
			}
		}
		handlers := make(protocol.WorkbenchHandlers)
		err := configure(handlers)
		if !enabled || err != nil {
			if len(handlers) != 0 || (!enabled && err != nil) {
				t.Fatal("unexpected desktop activation or setup error")
			}
			continue
		}
		if len(handlers) != 1 || handlers[protocol.WorkbenchDesktop] == nil {
			t.Fatal("unexpected handlers")
		}
	}
}
