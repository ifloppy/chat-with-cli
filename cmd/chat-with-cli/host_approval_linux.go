//go:build linux && !android

package main

import (
	"os"
	"path/filepath"
	"syscall"

	"github.com/ifloppy/chat-with-cli/internal/securefile"
)

func privateApprovalFile(path string) bool {
	d, err := os.Lstat(filepath.Dir(path))
	if err != nil || !d.IsDir() || d.Mode().Perm()&0022 != 0 || d.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return false
	}
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0077 == 0 && info.Size() <= 65536 &&
		info.Sys().(*syscall.Stat_t).Uid == uint32(os.Geteuid()) && securefile.CheckSingleLink(info, "approval state") == nil
}
