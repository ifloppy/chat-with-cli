package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/protocol"
	"github.com/ifloppy/chat-with-cli/internal/workbenchdesktop"
)

func newWorkbenchDesktop() (protocol.WorkbenchHandler, error) {
	service, err := workbenchdesktop.New()
	if err != nil {
		return nil, fmt.Errorf("dedicated desktop requires Linux, systemd user scopes, bubblewrap, KWin, Xwayland, KWrite, KCalc, xdotool, xrandr and Python Pillow: %w", err)
	}
	if err := probeWorkbenchIsolation(true); err != nil {
		return nil, err
	}
	return service.Handle, nil
}

// Check the user manager and isolation runtime before advertising. Run a
// fixed no-op (or an isolated Pillow import), never a shell or a display.
// Real session creation still verifies the actual per-provider scope limits.
func probeWorkbenchIsolation(desktop bool) error {
	controllers, err := os.ReadFile("/sys/fs/cgroup/cgroup.controllers")
	for _, name := range []string{"cpu", "memory", "pids"} {
		if err != nil || !slices.Contains(strings.Fields(string(controllers)), name) {
			return fmt.Errorf("cgroup v2 %s controller unavailable", name)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	args := []string{"--user", "--scope", "--quiet", "--collect", "-p", "RuntimeMaxSec=4",
		"-p", "MemoryMax=128M", "-p", "MemorySwapMax=0", "-p", "TasksMax=32", "-p", "CPUQuota=50%",
		"--", "/usr/bin/bwrap", "--unshare-all", "--unshare-user", "--disable-userns", "--assert-userns-disabled",
		"--die-with-parent", "--new-session", "--cap-drop", "ALL", "--clearenv",
		"--ro-bind", "/usr/bin", "/usr/bin", "--ro-bind", "/usr/lib", "/usr/lib",
		"--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib", "/lib64", "--dev", "/dev", "--"}
	if desktop {
		args = append(args, "/usr/bin/python3", "-I", "-B", "-c", "from PIL import ImageGrab, features; raise SystemExit(not features.check('xcb'))")
	} else {
		args = append(args, "/usr/bin/true")
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/systemd-run", args...)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/bin", "LANG=C", fmt.Sprintf("XDG_RUNTIME_DIR=/run/user/%d", os.Getuid())}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("isolated provider preflight failed (check systemd user scopes, bubblewrap and provider dependencies): %w", err)
	}
	return nil
}
