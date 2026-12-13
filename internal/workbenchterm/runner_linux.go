//go:build linux && !android

package workbenchterm

import (
	"bytes"
	"context"
	"crypto/rand"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"
)

// Nothing from a browser selects a command, mount, directory or host. The
// initial release supports only a fresh, memory-backed scratch workspace.
type linuxRunner struct{ args []string }

const initialPrompt = "cwc$ "

func trustedSystemFile(path string) (string, error) {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(real, "/usr/") && !strings.HasPrefix(real, "/lib/") && !strings.HasPrefix(real, "/lib64/") {
		return "", ErrDenied
	}
	for name := real; name != "/"; name = filepath.Dir(name) {
		fi, err := os.Lstat(name)
		if err != nil || fi.Sys().(*syscall.Stat_t).Uid != 0 || fi.Mode()&0o022 != 0 ||
			(name == real && (!fi.Mode().IsRegular() || fi.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0)) {
			return "", ErrDenied
		}
	}
	return real, nil
}

// Resolve only the fixed commands' runtime ELF dependencies. Do not mount
// /usr, /etc, the host's runtime directory, a project, or any device socket.
func isolatedTools() ([]string, error) {
	arch := map[string]string{"amd64": "x86_64-linux-gnu", "arm64": "aarch64-linux-gnu"}[runtime.GOARCH]
	if arch == "" {
		return nil, ErrDenied
	}
	dirs := []string{"/usr/lib/" + arch, "/lib/" + arch, "/usr/lib64", "/lib64", "/usr/lib", "/lib"}
	var args []string
	bound := map[string]bool{}
	var add func(string, string) error
	add = func(src, dst string) error {
		if bound[dst] {
			return nil
		}
		path, err := trustedSystemFile(src)
		if err != nil {
			return err
		}
		f, err := elf.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		bound[dst] = true
		args = append(args, "--ro-bind", path, dst)
		for _, prog := range f.Progs {
			if prog.Type != elf.PT_INTERP {
				continue
			}
			b, err := io.ReadAll(io.LimitReader(prog.Open(), 256))
			interp := strings.TrimRight(string(b), "\x00")
			if err != nil || !filepath.IsAbs(interp) || filepath.Clean(interp) != interp {
				return ErrDenied
			}
			if err := add(interp, interp); err != nil {
				return err
			}
		}
		deps, err := f.ImportedLibraries()
		if err != nil {
			return err
		}
		for _, name := range deps {
			if name != filepath.Base(name) || !strings.Contains(name, ".so") {
				return ErrDenied
			}
			found := false
			for _, dir := range dirs {
				source := filepath.Join(dir, name)
				if _, err := os.Stat(source); err != nil {
					continue
				}
				if err := add(source, "/lib/"+name); err != nil {
					return err
				}
				found = true
				break
			}
			if !found {
				return ErrDenied
			}
		}
		return nil
	}
	for _, name := range []string{"bash", "cat", "ls", "mkdir", "sleep", "stty"} {
		if err := add("/usr/bin/"+name, "/bin/"+name); err != nil {
			return nil, err
		}
	}
	return args, nil
}

func NewLinuxRunner() (IsolatedRunner, error) {
	if os.Geteuid() == 0 {
		return nil, ErrDenied
	}
	for _, path := range []string{"/usr/bin/systemd-run", "/usr/bin/bwrap"} {
		if _, err := trustedSystemFile(path); err != nil {
			return nil, err
		}
	}
	tools, err := isolatedTools()
	if err != nil {
		return nil, err
	}
	args := []string{"--user", "--scope", "--quiet", "--collect",
		"--property=MemoryMax=128M", "--property=MemorySwapMax=0", "--property=TasksMax=32", "--property=CPUQuota=50%",
		"--", "/usr/bin/bwrap", "--unshare-user", "--disable-userns", "--assert-userns-disabled",
		"--unshare-pid", "--unshare-net", "--unshare-uts", "--unshare-ipc", "--unshare-cgroup",
		"--die-with-parent", "--cap-drop", "ALL", "--clearenv", "--hostname", "cwc",
		"--setenv", "PATH", "/bin", "--setenv", "HOME", "/work", "--setenv", "TMPDIR", "/tmp",
		"--setenv", "TERM", "dumb", "--setenv", "LANG", "C", "--setenv", "HISTFILE", "/dev/null",
		"--setenv", "PS1", initialPrompt, "--setenv", "LD_LIBRARY_PATH", "/lib",
		"--dev", "/dev", "--size", "16777216", "--tmpfs", "/work", "--size", "8388608", "--tmpfs", "/tmp"}
	args = append(args, tools...)
	args = append(args, "--remount-ro", "/", "--chdir", "/work", "--", "/bin/bash", "--noprofile", "--norc", "-i")
	return &linuxRunner{args}, nil
}

type linuxPTY struct {
	cmd    *exec.Cmd
	file   *os.File
	reader io.Reader
	unit   string
	once   sync.Once
}

// Reject installations where the user manager silently lacks cgroup v2
// resource controllers. This check precedes the first byte of guest input.
func (t *linuxPTY) boundedScope() bool {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", t.cmd.Process.Pid))
	if err != nil || !strings.HasPrefix(string(b), "0::/") {
		return false
	}
	path := strings.TrimPrefix(strings.TrimSpace(string(b)), "0::")
	if filepath.Base(path) != t.unit || filepath.Clean(path) != path {
		return false
	}
	for file, limit := range map[string]string{"pids.max": "32", "memory.max": "134217728", "memory.swap.max": "0", "cpu.max": "50000 100000"} {
		data, err := os.ReadFile(filepath.Join("/sys/fs/cgroup", path, file))
		if err != nil || strings.TrimSpace(string(data)) != limit {
			return false
		}
	}
	return true
}

func (l *linuxRunner) StartIsolated(ctx context.Context, _ Scope) (io.ReadWriteCloser, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	unit := "cwc-terminal-" + strings.ToLower(rand.Text()) + ".scope"
	cmd := exec.Command("/usr/bin/systemd-run", append([]string{"--unit=" + unit}, l.args...)...)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/bin", "XDG_RUNTIME_DIR=/run/user/" + strconv.Itoa(os.Getuid()), "LANG=C"}
	// StartWithSize creates a new session and controlling PTY. No host
	// terminal or original standard stream is available inside the namespace.
	file, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: 24, Cols: 80})
	if err != nil {
		return nil, err
	}
	t := &linuxPTY{cmd: cmd, file: file, unit: unit}
	timer := time.AfterFunc(5*time.Second, func() { _ = t.Close() })
	stop := context.AfterFunc(ctx, func() { _ = t.Close() })
	prompt := make([]byte, len(initialPrompt))
	_, err = io.ReadFull(file, prompt)
	ready := timer.Stop() && stop() && err == nil && string(prompt) == initialPrompt && t.boundedScope() && ctx.Err() == nil
	if !ready {
		_ = t.Close()
		return nil, errors.New("isolated terminal startup or cgroup verification failed")
	}
	t.reader = io.MultiReader(bytes.NewReader(prompt), file)
	return t, nil
}

func (t *linuxPTY) Read(b []byte) (int, error)  { return t.reader.Read(b) }
func (t *linuxPTY) Write(b []byte) (int, error) { return t.file.Write(b) }
func (t *linuxPTY) Resize(cols, rows uint16) error {
	raw, err := t.file.SyscallConn()
	if err != nil {
		return err
	}
	var ioctlErr error
	err = raw.Control(func(fd uintptr) {
		ioctlErr = unix.IoctlSetWinsize(int(fd), unix.TIOCSWINSZ, &unix.Winsize{Col: cols, Row: rows})
	})
	if err != nil {
		return err
	}
	return ioctlErr
}

func (t *linuxPTY) Close() error {
	t.once.Do(func() {
		// Killing the private namespace supervisor drops its entire PID
		// namespace, including children which changed process groups.
		_ = t.cmd.Process.Kill()
		_ = t.cmd.Wait()
		_ = t.file.Close()
	})
	return nil
}
