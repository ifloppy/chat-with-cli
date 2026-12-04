package oauthclient

import (
	"github.com/ifloppy/chat-with-cli/internal/securefile"
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
)

func withCredentialStoreLock(path string, fn func() error) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := securefile.Open(path+".lock", os.O_CREATE|os.O_RDWR, 0600, "credential store lock")
	if err != nil {
		return err
	}
	defer f.Close()
	if err := securefile.RestrictFile(f); err != nil {
		return err
	}
	var ov windows.Overlapped
	h := windows.Handle(f.Fd())
	if err := windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &ov); err != nil {
		return err
	}
	defer windows.UnlockFileEx(h, 0, 1, 0, &ov)
	return fn()
}
