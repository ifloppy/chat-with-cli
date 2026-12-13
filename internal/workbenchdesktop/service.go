// Package workbenchdesktop is a single-controller, temporary, private Linux
// display. It never uses the host compositor, X server, input devices, files
// or network. A grant is necessary but does not enable this provider by itself.
package workbenchdesktop

import (
	"bufio"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/protocol"
)

//go:embed display.py
var helper string

var unavailable = errors.New("private desktop unavailable")

type Command struct {
	Op, ID, Key string
	X, Y        int
}

type Frame struct {
	ID, JPEG string
}

// New is explicit opt-in. The only graphical apps are an isolated text
// editor and calculator; no caller-supplied programs, paths or environment.
func New() (*Service, error) {
	if runtime.GOOS != "linux" || os.Getuid() == 0 {
		return nil, unavailable
	}
	for _, bin := range []string{"systemd-run", "bwrap", "kwin_wayland", "Xwayland", "dbus-run-session", "kwrite", "kcalc", "xdotool", "xrandr", "python3"} {
		st, err := os.Stat("/usr/bin/" + bin)
		if err != nil || !st.Mode().IsRegular() || st.Mode()&0111 == 0 {
			return nil, unavailable
		}
	}
	return &Service{enabled: true}, nil
}

type Service struct {
	mu      sync.Mutex
	enabled bool
	active  *display
}
type display struct {
	id       string
	scope    protocol.WorkbenchScope
	cancel   context.CancelFunc
	done     chan struct{}
	deadline *time.Timer
	stdin    io.WriteCloser
	stdout   *bufio.Reader
}

// Verify actual cgroup v2 enforcement before creating a display. A manager
// without delegated controllers may otherwise accept properties but ignore
// their limits. No request fields are interpolated in this fixed preflight.
const checkScope = `
import os, sys
from pathlib import Path
cg = Path("/sys/fs/cgroup") / Path("/proc/self/cgroup").read_text().strip().split("::", 1)[1].lstrip("/")
def cap(name):
    return int((cg / name).read_text())
quota, period = map(int, (cg / "cpu.max").read_text().split())
if (cap("memory.max") > 768 * 1024 * 1024 or cap("memory.swap.max") != 0
        or cap("pids.max") > 192 or quota * 2 > period * 3):
    sys.exit(1)
os.execv(sys.argv[1], sys.argv[1:])
`

func start(ctx context.Context, scope protocol.WorkbenchScope) (*display, error) {
	passwd, writer, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer passwd.Close()
	_, err = fmt.Fprintf(writer, "guest:x:%d:%d:Guest:/home/guest:/usr/bin/sh\n", os.Getuid(), os.Getgid())
	writer.Close()
	if err != nil {
		return nil, err
	}
	limit := time.Now().Add(10 * time.Minute)
	if scope.ExpiresAt.Before(limit) {
		limit = scope.ExpiresAt
	}
	ctx, cancel := context.WithDeadline(ctx, limit)
	cmd := exec.CommandContext(ctx, "/usr/bin/systemd-run",
		"--user", "--scope", "--quiet", "--collect",
		"-p", "MemoryMax=768M", "-p", "MemorySwapMax=0", "-p", "CPUQuota=150%", "-p", "TasksMax=192", "-p", "RuntimeMaxSec=620",
		"--", "/usr/bin/python3", "-I", "-S", "-c", checkScope, "/usr/bin/bwrap",
		"--unshare-all", "--unshare-user", "--disable-userns", "--die-with-parent", "--new-session", "--cap-drop", "ALL", "--clearenv",
		"--ro-bind", "/usr/bin", "/usr/bin", "--ro-bind", "/usr/lib", "/usr/lib", "--ro-bind", "/usr/share", "/usr/share",
		"--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib", "/lib64",
		"--proc", "/proc", "--dev", "/dev", "--size", "268435456", "--tmpfs", "/tmp",
		"--size", "67108864", "--tmpfs", "/home", "--dir", "/home/guest", "--dir", "/run/user", "--perms", "0700", "--dir", "/run/user/guest",
		"--ro-bind", "/etc/fonts", "/etc/fonts", "--file", "3", "/etc/passwd", "--chdir", "/home/guest",
		"--setenv", "XDG_RUNTIME_DIR", "/run/user/guest", "--setenv", "HOME", "/home/guest", "--setenv", "PATH", "/usr/bin",
		"--setenv", "LIBGL_ALWAYS_SOFTWARE", "1", "--setenv", "GALLIUM_DRIVER", "llvmpipe", "--setenv", "QT_QUICK_BACKEND", "software",
		"--setenv", "LANG", "C.UTF-8", "--setenv", "CWC_PRIVATE_DISPLAY", "1",
		"--", "/usr/bin/dbus-run-session", "--", "/usr/bin/python3", "-I", "-c", helper)
	cmd.Env = []string{"PATH=/usr/bin", "LANG=C.UTF-8", fmt.Sprintf("XDG_RUNTIME_DIR=/run/user/%d", os.Getuid())}
	cmd.ExtraFiles = []*os.File{passwd}
	cmd.WaitDelay = time.Second
	in, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		in.Close()
		cancel()
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		in.Close()
		out.Close()
		cancel()
		return nil, err
	}
	d := &display{id: rand.Text(), scope: scope, cancel: cancel, done: make(chan struct{}), stdin: in, stdout: bufio.NewReaderSize(out, 1<<20)}
	d.deadline = time.AfterFunc(8*time.Second, cancel)
	go func() {
		_ = cmd.Wait()
		d.deadline.Stop()
		cancel()
		close(d.done)
	}()
	return d, nil
}

func valid(c Command) bool {
	switch c.Op {
	case "open", "close", "frame", "kwrite", "kcalc":
		return true
	case "click":
		return c.X >= 0 && c.X < 960 && c.Y >= 0 && c.Y < 620
	case "key":
		if len(c.Key) == 1 {
			return c.Key[0] >= 32 && c.Key[0] < 127
		}
		switch c.Key {
		case "Return", "BackSpace", "Delete", "Escape", "Tab", "Left", "Right", "Up", "Down", "Home", "End":
			return true
		}
	}
	return false
}

// Active reports whether the private provider process is still running.
func (s *Service) Active() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active == nil {
		return false
	}
	select {
	case <-s.active.done:
		return false
	default:
		return true
	}
}

func (s *Service) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeLocked()
}

func (s *Service) closeLocked() {
	if d := s.active; d != nil {
		d.cancel()
		<-d.done
		s.active = nil
	}
}

func (s *Service) Handle(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
	var c Command
	if s == nil || !s.enabled || len(raw) > 512 || json.Unmarshal(raw, &c) != nil || !valid(c) {
		return nil, unavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	scope, ok := protocol.WorkbenchScopeFrom(ctx)
	if !ok {
		return nil, unavailable
	}
	if d := s.active; d != nil {
		select {
		case <-d.done:
			s.active = nil
		default:
		}
	}
	if c.Op == "open" {
		if s.active != nil || c.ID != "" {
			return nil, unavailable
		}
		d, err := start(ctx, scope)
		if err != nil {
			return nil, unavailable
		}
		s.active = d
		go func() {
			<-d.done
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.active == d {
				s.active = nil
			}
		}()
		c.Op, c.ID = "kwrite", d.id
	}
	d := s.active
	if d == nil || d.scope != scope || d.id != c.ID {
		return nil, unavailable
	}
	if c.Op == "close" {
		s.closeLocked()
		return json.RawMessage("{}"), nil
	}
	if json.NewEncoder(d.stdin).Encode(c) != nil {
		s.closeLocked()
		return nil, unavailable
	}
	data, err := d.stdout.ReadSlice('\n')
	if err != nil || ctx.Err() != nil || !time.Now().Before(scope.ExpiresAt) {
		s.closeLocked()
		return nil, unavailable
	}
	// If the browser, permission or broker goes away it cannot renew this
	// short lease. Connection loss also cancels the namespace immediately.
	d.deadline.Reset(4 * time.Second)
	return json.Marshal(Frame{ID: d.id, JPEG: strings.TrimSpace(string(data))})
}
