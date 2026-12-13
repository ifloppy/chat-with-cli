//go:build !windows

package engine

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/creack/pty"
)

type unixTaskTerminal struct {
	*os.File
	process *os.Process
}

func processExists(pid int) bool {
	return pid > 0 && syscall.Kill(pid, 0) == nil
}
func startTaskTerminal(cmd *exec.Cmd) (taskTerminal, error) {
	f, err := pty.Start(cmd)
	if err != nil {
		return nil, err
	}
	t := &unixTaskTerminal{File: f, process: cmd.Process}
	// PTY setup uses File.Fd for ioctls, which puts the master in blocking
	// mode. Restore nonblocking I/O before any reader starts. Do not call
	// Fd again: the Go poller must be able to interrupt pending reads.
	if err = syscall.SetNonblock(int(f.Fd()), true); err == nil {
		err = f.SetDeadline(time.Time{})
	}
	if err != nil {
		_ = t.Stop(syscall.SIGKILL)
		_ = f.Close()
		_ = cmd.Wait()
		return nil, fmt.Errorf("configure interruptible PTY: %w", err)
	}
	return t, nil
}
func (t *unixTaskTerminal) Stop(sig syscall.Signal) error {
	if err := syscall.Kill(-t.process.Pid, sig); err == nil {
		return nil
	}
	return t.process.Signal(sig)
}
func (t *unixTaskTerminal) Finish() {
	// Process exit can precede the very first read. Let the existing copy
	// loop consume the tail instead of closing its file here. A descendant
	// retaining the slave must not hold either input or the task slot open.
	now := time.Now()
	if t.File.SetWriteDeadline(now) != nil || t.File.SetReadDeadline(now.Add(time.Second)) != nil {
		_ = t.File.Close()
	}
}
