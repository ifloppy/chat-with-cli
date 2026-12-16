//go:build linux

package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ifloppy/chat-with-cli/internal/protocol"
)

func TestBrowserKernelCounters(t *testing.T) {
	total, idle, ok := procCPU(strings.NewReader("cpu  10 5 5 40 7 3 2 1 800 200\ncpu0 0 0 0 0"))
	if !ok || total != 73 || idle != 47 {
		t.Fatalf("total=%d idle=%d ok=%v", total, idle, ok)
	}
	if _, _, ok := procCPU(strings.NewReader("cpu broken 1 2 3")); ok {
		t.Fatal("accepted invalid CPU counter")
	}
	mem, avail := procMemory(strings.NewReader("MemTotal: 1024 kB\nMemFree: 1 kB\nMemAvailable: 256 kB\n"))
	if mem != 1<<20 || avail != 1<<18 {
		t.Fatalf("memory=%d available=%d", mem, avail)
	}
	if mem, _ := procMemory(strings.NewReader("MemTotal: 1024 kB\n")); mem != 0 {
		t.Fatal("missing MemAvailable should not imply 100% memory usage")
	}
}

func TestBrowserDirectoryIsBoundedAndOptIn(t *testing.T) {
	root := t.TempDir()
	private := filepath.Join(root, "reserved")
	sub := filepath.Join(root, "sub")
	outside := t.TempDir()
	for _, p := range []string{private, sub, filepath.Join(root, ".hidden-dir")} {
		if err := os.Mkdir(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{filepath.Join(root, "a.txt"), filepath.Join(root, ".hidden"), filepath.Join(sub, "inner.txt"), filepath.Join(outside, "outside-secret")} {
		if err := os.WriteFile(p, []byte("never render these bytes"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(root, "external")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(sub, filepath.Join(root, "internal")); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Roots: []string{root}, ProtectedPaths: []string{private}, StateDir: t.TempDir()}
	disabled, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer disabled.Close()
	if _, err := disabled.browserFiles(t.Context(), protocol.BrowserFilesQuery{}); err == nil {
		t.Fatal("default should not expose browser files")
	}
	cfg.AllowBrowserFiles = true
	e, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	res, err := e.browserFiles(t.Context(), protocol.BrowserFilesQuery{Root: 1})
	if err != nil || len(res.Entries) != 2 || res.Entries[0].Name != "sub" || !res.Entries[0].Directory || res.Entries[1].Name != "a.txt" {
		t.Fatalf("unexpected filtered view: %#v %v", res, err)
	}
	for _, p := range []string{"../", "sub/../", "/etc", "./sub", ".hidden-dir", "external", "internal", "reserved", "sub//child", "a.txt", "C:\\Windows", "sub/\n"} {
		if _, err := e.browserFiles(t.Context(), protocol.BrowserFilesQuery{Root: 1, Path: p}); err == nil {
			t.Errorf("accepted path %q", p)
		}
	}
	subRes, err := e.browserFiles(t.Context(), protocol.BrowserFilesQuery{Root: 1, Path: "sub"})
	if err != nil || len(subRes.Entries) != 1 || subRes.Entries[0].Name != "inner.txt" {
		t.Fatalf("subfolder: %#v, %v", subRes, err)
	}
	for i := range protocol.BrowserDirectoryLimit + 5 {
		if err := os.WriteFile(filepath.Join(sub, fmt.Sprintf("test-%04d", i)), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	capped, err := e.browserFiles(t.Context(), protocol.BrowserFilesQuery{Root: 1, Path: "sub"})
	if err != nil || !capped.Truncated || len(capped.Entries) != protocol.BrowserDirectoryLimit {
		t.Fatalf("view count=%d, truncated=%t, err=%v", len(capped.Entries), capped.Truncated, err)
	}
}
