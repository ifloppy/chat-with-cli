//go:build linux && !android

package engine

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

const (
	privatePrompt = "cwc-device$ "
	privateHome   = "/tmp/.cwc-pty-home"
)

type devicePTY struct {
	*privatePTYLease
	ctx           context.Context
	owner         func() bool
	file          *os.File
	input, output sync.Mutex
	reader        io.Reader
	started       time.Time
	lastInput     atomic.Int64
	scope         string
}

// OpenPrivatePTY is device-side only. It never accepts a shell, command,
// task handle, environment or additional mounts. Use the same CLI sandbox
// subcommand and PTY primitive as the Agent, without TaskManager.Start's
// persistent journal or /bin/sh -lc. No fallback to a less restricted mode.
func (e *Engine) OpenPrivatePTY(parent context.Context, source PrivatePTYSource) (PrivatePTY, error) {
	return e.openPrivatePTY(parent, source, "/proc/self/exe")
}

// The CLI path is internal so a Go test can provide the real compiled CLI
// rather than accidentally running the Go test harness as exec-sandbox.
func (e *Engine) openPrivatePTY(parent context.Context, source PrivatePTYSource, cli string) (PrivatePTY, error) {
	// Raw VT cannot reliably redact terms split across frames. Never
	// silently bypass a device's existing line-redaction policy.
	if len(e.cfg.RedactLineTerms) != 0 || parent == nil || !source.Enabled || !e.cfg.AllowExec || e.cfg.ExecSandbox != "landlock" ||
		(source.AllowWrite && !e.cfg.AllowFileWrite) || source.OwnerActive == nil ||
		e.checkContext(parent) != nil || !source.OwnerActive() || e.ValidateExecConfiguration() != nil ||
		os.Geteuid() == 0 {
		return nil, errPrivatePTY
	}
	project, err := e.privateProject(source.Root)
	if err != nil {
		return nil, errPrivatePTY
	}
	defer project.Close()
	binary, err := os.Open(cli)
	if err != nil {
		return nil, errPrivatePTY
	}
	defer binary.Close()
	killCtx, stop := e.WorkbenchContext(parent)
	ctx, cancel := context.WithTimeout(killCtx, 30*time.Minute)
	lease := &privatePTYLease{cancel: cancel, done: make(chan struct{})}
	e.privatePTYMu.Lock()
	if e.privatePTYClosed || e.privatePTY != nil || ctx.Err() != nil {
		e.privatePTYMu.Unlock()
		cancel()
		stop()
		return nil, errPrivatePTY
	}
	select {
	case e.tasks.slots <- struct{}{}:
	default:
		e.privatePTYMu.Unlock()
		cancel()
		stop()
		return nil, errPrivatePTY
	}
	e.privatePTY = lease
	e.privatePTYMu.Unlock()
	release := func() {
		cancel()
		stop()
		e.privatePTYMu.Lock()
		<-e.tasks.slots
		e.privatePTY = nil
		close(lease.done)
		e.privatePTYMu.Unlock()
	}

	unit := "cwc-owner-" + strings.ToLower(rand.Text()) + ".scope"
	cmd := privateCommand(source, unit, project, binary)
	if e.checkContext(ctx) != nil || !source.OwnerActive() {
		release()
		return nil, errPrivatePTY
	}
	term, err := startTaskTerminal(cmd)
	if err != nil {
		release()
		return nil, errPrivatePTY
	}
	p := &devicePTY{privatePTYLease: lease, ctx: ctx, owner: source.OwnerActive,
		file: term.(*unixTaskTerminal).File, started: time.Now()}
	// The process waiter owns the slot until the supervisor and PTY are gone.
	go p.supervise(cmd, term, release)
	if !p.ready(cmd.Process.Pid, unit) || !p.active() {
		_ = p.Close()
		return nil, errPrivatePTY
	}
	return p, nil
}

func (e *Engine) privateProject(root string) (*os.File, error) {
	// Preserve the actual absolute project path in the namespace. Never let a
	// project replace a runtime mount, the private home or the device bootstrap.
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || strings.TrimSpace(root) != root ||
		filepath.Dir(root) == "/" || pathWithin(privateHome, root) || e.rootTouchesProtectedPath(root) {
		return nil, errPrivatePTY
	}
	for _, system := range []string{"/usr", "/lib", "/lib64", "/bin", "/etc", "/proc", "/sys", "/dev", "/run", "/cwc"} {
		if pathWithin(system, root) {
			return nil, errPrivatePTY
		}
	}
	for _, dir := range []string{"/usr/bin", "/usr/lib", "/usr/lib64", "/usr/share/terminfo"} {
		if e.rootTouchesProtectedPath(dir) {
			return nil, errPrivatePTY
		}
	}
	path, err := e.ResolvePath(root)
	if err != nil || path != root {
		return nil, errPrivatePTY
	}
	// Pin the chosen directory, not just its name, through namespace setup.
	fd, err := unix.Openat2(unix.AT_FDCWD, root, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), root), nil
}

func privateCommand(source PrivatePTYSource, unit string, project, binary *os.File) *exec.Cmd {
	bind := "--ro-bind-fd"
	if source.AllowWrite {
		bind = "--bind-fd"
	}
	args := []string{"--unit=" + unit, "--user", "--scope", "--quiet", "--collect",
		"--property=MemoryMax=256M", "--property=MemorySwapMax=0", "--property=TasksMax=64", "--property=CPUQuota=100%",
		"--", "/usr/bin/bwrap", "--unshare-user", "--disable-userns", "--assert-userns-disabled",
		"--unshare-pid", "--unshare-net", "--unshare-ipc", "--unshare-cgroup", "--unshare-uts",
		"--die-with-parent", "--cap-drop", "ALL", "--clearenv", "--hostname", "cwc-device",
		"--ro-bind", "/usr/bin", "/usr/bin", "--ro-bind", "/usr/lib", "/usr/lib",
		"--ro-bind-try", "/usr/lib64", "/usr/lib64", "--ro-bind-try", "/usr/share/terminfo", "/usr/share/terminfo",
		"--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
		"--dev", "/dev", "--proc", "/proc", "--size", "67108864", "--tmpfs", "/tmp", "--dir", privateHome,
		"--setenv", "PATH", "/usr/bin:/bin", "--setenv", "TERM", "xterm-256color", "--setenv", "LANG", "C.UTF-8",
		"--setenv", "HISTFILE", "/dev/null", "--setenv", "PS1", privatePrompt, "--setenv", "HOME", privateHome,
		"--setenv", "TMPDIR", privateHome,
		bind, "3", source.Root, "--ro-bind-fd", "4", "/cwc", "--remount-ro", "/", "--chdir", "/",
		"--", "/cwc", "exec-sandbox", "--cwd", source.Root, "--root", source.Root, "--temp-dir", privateHome}
	if source.AllowWrite {
		args = append(args, "--allow-write")
	}
	args = append(args, "--", "/bin/bash", "--noprofile", "--norc", "-i")
	cmd := exec.Command("/usr/bin/systemd-run", args...)
	cmd.Dir = "/"
	cmd.ExtraFiles = []*os.File{project, binary}
	cmd.Env = []string{"PATH=/usr/bin", "LANG=C", "XDG_RUNTIME_DIR=/run/user/" + strconv.Itoa(os.Getuid())}
	return cmd
}

func (p *devicePTY) ready(pid int, unit string) bool {
	if p.file.SetReadDeadline(time.Now().Add(5*time.Second)) != nil {
		return false
	}
	// Bash may enable bracketed paste before the prompt. No other startup
	// output is accepted or exposed to the caller.
	const bracket = "\x1b[?2004h"
	prompt := make([]byte, len(privatePrompt))
	if _, err := io.ReadFull(p.file, prompt); err != nil {
		return false
	}
	if bytes.HasPrefix(prompt, []byte(bracket)) {
		extra := make([]byte, len(bracket))
		if _, err := io.ReadFull(p.file, extra); err != nil {
			return false
		}
		prompt = append(prompt, extra...)
	}
	if string(prompt) != privatePrompt && string(prompt) != bracket+privatePrompt {
		return false
	}
	if p.file.SetReadDeadline(time.Time{}) != nil {
		return false
	}
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil || !strings.HasPrefix(string(data), "0::/") {
		return false
	}
	scope := strings.TrimPrefix(strings.TrimSpace(string(data)), "0::")
	if filepath.Clean(scope) != scope || filepath.Base(scope) != unit {
		return false
	}
	p.scope = filepath.Join("/sys/fs/cgroup", scope)
	for name, want := range map[string]string{"pids.max": "64", "memory.max": "268435456", "memory.swap.max": "0", "cpu.max": "100000 100000"} {
		got, err := os.ReadFile(filepath.Join(p.scope, name))
		if err != nil || strings.TrimSpace(string(got)) != want {
			return false
		}
	}
	p.reader = io.MultiReader(bytes.NewReader(prompt), p.file)
	return true
}

func (p *devicePTY) active() bool {
	if p.ctx.Err() != nil || time.Since(p.started)-time.Duration(p.lastInput.Load()) >= 5*time.Minute || !p.owner() || p.ctx.Err() != nil {
		p.cancel()
		return false
	}
	return true
}

func (p *devicePTY) supervise(cmd *exec.Cmd, term taskTerminal, release func()) {
	defer release()
	defer term.Close()
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-p.ctx.Done():
			// The private PID namespace supervisor owns every descendant, including
			// jobs in other process groups. Interrupt blocked I/O before waiting.
			_ = cmd.Process.Kill()
			_ = term.Close()
			<-exited
			return
		case <-exited:
			// Preserve the last output frame after a normal exit, but never let a
			// non-reading caller retain a session indefinitely.
			term.Finish()
			select {
			case <-p.ctx.Done():
			case <-time.After(time.Second):
			}
			return
		case <-tick.C:
			p.active()
		}
	}
}

func (p *devicePTY) Done() <-chan struct{} { return p.done }
func (p *devicePTY) Close() error          { p.cancel(); <-p.done; return nil }

func (p *devicePTY) Read(buf []byte) (int, error) {
	p.output.Lock()
	defer p.output.Unlock()
	if !p.active() {
		return 0, errPrivatePTY
	}
	buf = buf[:min(len(buf), 8192)]
	n, err := p.reader.Read(buf)
	if !p.active() {
		clear(buf[:n])
		return 0, errPrivatePTY
	}
	if err != nil {
		p.cancel()
	}
	return n, err
}

func (p *devicePTY) Write(data []byte) (int, error) {
	p.input.Lock()
	defer p.input.Unlock()
	if !p.active() {
		return 0, errPrivatePTY
	}
	if len(data) > 8192 {
		return 0, errors.New("private terminal input frame too large")
	}
	if err := p.file.SetWriteDeadline(time.Now().Add(3 * time.Second)); err != nil {
		p.cancel()
		return 0, errPrivatePTY
	}
	n, err := p.file.Write(data)
	if !p.active() {
		return n, errPrivatePTY
	}
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	if err != nil {
		p.cancel()
	} else if n > 0 {
		p.lastInput.Store(int64(time.Since(p.started)))
	}
	return n, err
}

func (p *devicePTY) Resize(cols, rows uint16) error {
	p.input.Lock()
	defer p.input.Unlock()
	if !p.active() || cols < 10 || cols > 500 || rows < 3 || rows > 300 {
		return errPrivatePTY
	}
	conn, err := p.file.SyscallConn()
	if err != nil {
		p.cancel()
		return errPrivatePTY
	}
	var resizeErr error
	err = conn.Control(func(fd uintptr) {
		resizeErr = unix.IoctlSetWinsize(int(fd), unix.TIOCSWINSZ, &unix.Winsize{Row: rows, Col: cols})
	})
	if err != nil || resizeErr != nil || !p.active() {
		p.cancel()
		return errPrivatePTY
	}
	return nil
}
