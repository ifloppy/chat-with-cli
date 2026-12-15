package engine

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

func clipboardFileOwned(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid())
}

func clipboardFileOwnGroup(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Gid == uint32(os.Getegid())
}

func configureClipboardProcess(cmd *exec.Cmd) {
	// Go applies the linux filename suffix to Android as well. The official
	// helper script and its descendants must not survive an RPC cancellation.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		} else {
			return err
		}
	}
}
