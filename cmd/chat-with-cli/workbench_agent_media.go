package main

import (
	"flag"
	"fmt"

	"github.com/ifloppy/chat-with-cli/internal/protocol"
	"github.com/ifloppy/chat-with-cli/internal/workbenchdesktop"
)

func addWorkbenchMediaFlags(fs *flag.FlagSet) func(protocol.WorkbenchHandlers) error {
	desktop := fs.Bool("workbench-desktop", false, "offer a temporary private Linux display with KWrite and KCalc, never the physical desktop")
	return func(handlers protocol.WorkbenchHandlers) error {
		if *desktop {
			service, err := workbenchdesktop.New()
			if err != nil {
				return fmt.Errorf("dedicated desktop requires Linux, systemd user scopes, bubblewrap, KWin, Xwayland, KWrite, KCalc, xdotool, xrandr and Python Pillow: %w", err)
			}
			handlers[protocol.WorkbenchDesktop] = service.Handle
		}
		return nil
	}
}
