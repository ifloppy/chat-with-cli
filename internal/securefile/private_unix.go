//go:build !windows

package securefile

import (
	"fmt"
	"os"
)

func RestrictFile(f *os.File) error { return f.Chmod(0600) }
func RestrictDir(path string) error { return os.Chmod(path, 0700) }
func CheckPrivateFile(f *os.File) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if info.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("private file %s must not grant group or other access", f.Name())
	}
	return nil
}
func SyncDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
func checkOpenedLink(f *os.File, label string) error { return nil }
