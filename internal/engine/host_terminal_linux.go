//go:build linux && !android

package engine

import (
	"context"
	"crypto/rand"
	"errors"
	"log"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Local selection only. No shell, environment, username, task id, path or
// command comes from the network. A managed Agent's HOME/SHELL may be stale.
type hostAccount struct {
	name, home, shell, path string
}

func currentHostAccount() (hostAccount, bool) {
	var zero hostAccount
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" || os.Getuid() == 0 || os.Getuid() != os.Geteuid() || os.Getgid() != os.Getegid() {
		return zero, false
	}
	for _, binary := range []string{"/usr/bin/systemd-run", "/usr/bin/systemctl", "/usr/bin/setpriv", "/usr/bin/python3"} {
		st, err := os.Stat(binary)
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0111 == 0 {
			return zero, false
		}
	}
	u, err := user.Current()
	if err != nil || u.Uid != strconv.Itoa(os.Getuid()) || !filepath.IsAbs(u.HomeDir) || u.HomeDir == "/" {
		return zero, false
	}
	dir, err := os.Lstat(u.HomeDir)
	if err != nil || !dir.IsDir() || dir.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		return zero, false
	}
	entries, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return zero, false
	}
	for _, line := range strings.Split(string(entries), "\n") {
		f := strings.Split(line, ":")
		if len(f) != 7 || f[0] != u.Username || f[2] != u.Uid || f[5] != u.HomeDir {
			continue
		}
		shell := f[6]
		if !filepath.IsAbs(shell) || !slices.Contains([]string{"bash", "fish", "zsh", "sh", "dash", "ksh", "nu"}, filepath.Base(shell)) {
			return zero, false
		}
		st, err := os.Stat(shell)
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0111 == 0 || st.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
			return zero, false
		}
		parts := []string{filepath.Join(u.HomeDir, ".local/bin"), filepath.Join(u.HomeDir, ".cargo/bin")}
		for _, dir := range append(filepath.SplitList(os.Getenv("PATH")), "/usr/local/bin", "/usr/bin", "/bin") {
			if filepath.IsAbs(dir) && filepath.Clean(dir) == dir && !slices.Contains(parts, dir) {
				parts = append(parts, dir)
			}
		}
		return hostAccount{u.Username, u.HomeDir, shell, strings.Join(parts, ":")}, true
	}
	return zero, false
}

func (a hostAccount) command(unit string) *exec.Cmd {
	// An unprivileged transient scope tracks shell jobs even when job control
	// places them in other process groups. Pause before running any startup
	// files until the scope, uid and no_new_privs have been checked locally.
	cmd := exec.Command("/usr/bin/systemd-run", "--user", "--scope", "--quiet", "--collect", "--unit="+unit,
		"--property=RuntimeMaxSec=305s", "--property=TasksMax=256", "--",
		"/usr/bin/setpriv", "--no-new-privs", "--", "/usr/bin/python3", "-I", "-S", "-c", `import os
os.write(4,b"R")
os.close(4)
if os.read(3,1) != b"Y":
    raise SystemExit(1)
os.close(3)
shell=os.environ["SHELL"]
os.execv(shell,[shell,"-i"])`)
	cmd.Dir = a.home
	cmd.Env = []string{"HOME=" + a.home, "USER=" + a.name, "LOGNAME=" + a.name, "SHELL=" + a.shell, "PATH=" + a.path,
		"TERM=xterm-256color", "COLORTERM=truecolor", "LANG=C.UTF-8", "XDG_RUNTIME_DIR=/run/user/" + strconv.Itoa(os.Getuid())}
	return cmd
}

func hostScopeReady(ready *os.File, pid int, unit string) string {
	if ready.SetReadDeadline(time.Now().Add(2500*time.Millisecond)) != nil {
		return ""
	}
	var signal [1]byte
	if n, err := ready.Read(signal[:]); err != nil || n != 1 || signal[0] != 'R' {
		return ""
	}
	path := "/proc/" + strconv.Itoa(pid)
	status, err := os.ReadFile(path + "/status")
	if err != nil {
		return ""
	}
	values := make(map[string]string)
	for _, line := range strings.Split(string(status), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok {
			values[k] = strings.TrimSpace(v)
		}
	}
	uid := strconv.Itoa(os.Getuid())
	ids := strings.Fields(values["Uid"])
	group, err := os.ReadFile(path + "/cgroup")
	allowed := len(ids) == 4 && ids[0] == uid && ids[1] == uid && ids[2] == uid && ids[3] == uid && uid != "0" &&
		values["NoNewPrivs"] == "1" && values["CapEff"] != "" && strings.Trim(values["CapEff"], "0") == "" && err == nil &&
		strings.HasPrefix(string(group), "0::/") && filepath.Base(strings.TrimSpace(string(group))) == unit
	if !allowed {
		return ""
	}
	rel := strings.TrimPrefix(strings.TrimSpace(string(group)), "0::")
	if !filepath.IsAbs(rel) || filepath.Clean(rel) != rel || strings.ContainsAny(rel, "\n\r") {
		return ""
	}
	return filepath.Join("/sys/fs/cgroup", rel)
}

// A vanished scope or cgroup-v2 populated=0 confirms the kernel has no
// live members left, including jobs in their own process groups.
func hostScopeEmpty(scope string) bool {
	data, err := os.ReadFile(filepath.Join(scope, "cgroup.events"))
	return errors.Is(err, os.ErrNotExist) || err == nil && slices.Contains(strings.Split(string(data), "\n"), "populated 0")
}

func endHostScope(unit, scope string) error {
	if scope == "" {
		return nil
	} // the startup gate was never opened
	if !strings.HasPrefix(scope, "/sys/fs/cgroup/") || filepath.Clean(scope) != scope || filepath.Base(scope) != unit || !strings.HasPrefix(unit, "cwc-owner-host-") {
		return errPrivatePTY
	}
	if hostScopeEmpty(scope) {
		return nil
	}
	// Only this randomly named and independently verified session scope.
	// No PID number is signalled after its process has been reaped.
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/systemctl", "--user", "--no-ask-password", "kill", "--signal=KILL", unit)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "XDG_RUNTIME_DIR=/run/user/" + strconv.Itoa(os.Getuid())}
	cmd.Dir = "/"
	killErr := cmd.Run()
	if hostScopeEmpty(scope) {
		return nil
	}
	// If the user manager is unavailable or leaves live descendants, try the
	// same cgroup directly, only if delegated to this unprivileged user.
	if killErr != nil || !hostScopeEmpty(scope) {
		if file, err := os.OpenFile(filepath.Join(scope, "cgroup.kill"), os.O_WRONLY|syscall.O_NOFOLLOW, 0); err == nil {
			_, err = file.WriteString("1")
			if closeErr := file.Close(); err == nil {
				err = closeErr
			}
			if killErr != nil && err != nil && !hostScopeEmpty(scope) {
				return errPrivatePTY
			}
		}
	}
	until := time.Now().Add(700 * time.Millisecond)
	for time.Now().Before(until) {
		if hostScopeEmpty(scope) {
			return nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	return errPrivatePTY
}

type managedHostPTY struct {
	*devicePTY
	cleanupErr error // published by closing the done channel
}

func (p *managedHostPTY) Close() error {
	_ = p.devicePTY.Close()
	return p.cleanupErr
}

func (h *hostProvider) open(parent context.Context, active func() bool) (PrivatePTY, error) {
	e := h.e
	if !h.EnabledFor(e) || !active() || e.checkContext(parent) != nil {
		return nil, errPrivatePTY
	}
	stopCtx, stop := e.WorkbenchContext(parent)
	ctx, cancel := context.WithTimeout(stopCtx, 5*time.Minute)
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
	unit := "cwc-owner-host-" + strings.ToLower(rand.Text()) + ".scope"
	managed := &managedHostPTY{}
	release := func() {
		cancel()
		stop()
		if err := endHostScope(unit, lease.hostScope); err != nil {
			managed.cleanupErr = err
			log.Print("Host terminal: could not confirm session scope cleanup; check local jobs")
		}
		e.privatePTYMu.Lock()
		<-e.tasks.slots
		e.privatePTY = nil
		close(lease.done)
		e.privatePTYMu.Unlock()
	}
	// Fail closed if the Agent exits or local authorization is lost during
	// setup. Only these private pipes can release the startup gate.
	gate, send, err := os.Pipe()
	if err != nil {
		release()
		return nil, errPrivatePTY
	}
	defer send.Close()
	ready, signal, err := os.Pipe()
	if err != nil {
		gate.Close()
		release()
		return nil, errPrivatePTY
	}
	defer ready.Close()
	cmd := h.account.command(unit)
	cmd.ExtraFiles = []*os.File{gate, signal}
	term, err := startTaskTerminal(cmd)
	gate.Close()
	signal.Close()
	if err != nil {
		release()
		return nil, errPrivatePTY
	}
	scope := hostScopeReady(ready, cmd.Process.Pid, unit)
	e.privatePTYMu.Lock()
	lease.hostScope = scope
	e.privatePTYMu.Unlock()
	ok := scope != "" && ctx.Err() == nil && active()
	if ok {
		n, err := send.Write([]byte("Y"))
		ok = err == nil && n == 1
	}
	if !ok {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = term.Close()
		release()
		return nil, errPrivatePTY
	}
	file := term.(*unixTaskTerminal).File
	p := &devicePTY{privatePTYLease: lease, ctx: ctx, owner: active, file: file, reader: file, started: time.Now()}
	managed.devicePTY = p
	go p.supervise(cmd, term, release)
	return managed, nil
}
