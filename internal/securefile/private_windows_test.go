package securefile

import (
	"os"
	"testing"
)

func TestWindowsPrivateACL(t *testing.T) {
	dir := t.TempDir()
	if err := RestrictDir(dir); err != nil {
		t.Fatal(err)
	}
	f, err := os.CreateTemp(dir, "secret-*")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := RestrictFile(f); err != nil {
		t.Fatal(err)
	}
	if err := CheckPrivateFile(f); err != nil {
		t.Fatal(err)
	}
	if err := checkOpenedLink(f, "test"); err != nil {
		t.Fatal(err)
	}
}
