//go:build !linux

package engine

import (
	"os"
	"os/exec"
)

func clipboardFileOwned(os.FileInfo) bool    { return false }
func clipboardFileOwnGroup(os.FileInfo) bool { return false }
func configureClipboardProcess(*exec.Cmd)    {}
