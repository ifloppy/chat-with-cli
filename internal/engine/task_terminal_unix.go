//go:build !windows

package engine

import (
	"github.com/creack/pty"
	"os"
	"os/exec"
	"syscall"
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
	return &unixTaskTerminal{File: f, process: cmd.Process}, nil
}
func (t *unixTaskTerminal) Stop(sig syscall.Signal) error {
	if err := syscall.Kill(-t.process.Pid, sig); err == nil {
		return nil
	}
	return t.process.Signal(sig)
}
func (t *unixTaskTerminal) Finish() { _ = t.File.Close() }
