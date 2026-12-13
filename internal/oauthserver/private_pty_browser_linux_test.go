//go:build linux && !android

package oauthserver

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// An overlay puts a test-only loopback controller into a disposable copy
// of the real CLI. The device opens /proc/self/exe for exec-sandbox, so
// using a plain 'go test' executable for that role would not test the CLI.
func TestPrivatePTYBrowser(t *testing.T) {
	if os.Getenv("CWC_PRIVATE_PTY_TEST") != "1" || os.Getenv("CWC_WORKBENCH_BROWSER_TEST") != "1" {
		t.Skip("requires explicit opt-in, systemd user scopes, bubblewrap, Landlock, Chromium, Vim and Playwright")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	tmp := t.TempDir()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	overlay, err := json.Marshal(map[string]map[string]string{"Replace": {
		filepath.Join(dir, "..", "engine", "private_pty_observer.go"): filepath.Join(dir, "testdata", "private_pty_observer.go"),
		filepath.Join(dir, "private_pty_loopback.go"):                 filepath.Join(dir, "testdata", "private_pty_loopback.go"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(tmp, "overlay.json")
	if err := os.WriteFile(file, overlay, 0600); err != nil {
		t.Fatal(err)
	}
	cli := filepath.Join(tmp, "cwc")
	build := exec.CommandContext(ctx, "go", "build", "-race", "-overlay", file, "-o", cli, "../../cmd/chat-with-cli")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("fixture build: %v\n%s", err, out)
	}
	site, err := exec.CommandContext(ctx, "python3", "-c", "import site;print(site.getusersitepackages())").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, end := range []string{"revoke", "disconnect", "logout"} {
		t.Run(end, func(t *testing.T) {
			cmd := exec.CommandContext(ctx, cli, "test-private-pty-loopback")
			cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8", "HOME=" + tmp, "PYTHONPATH=" + strings.TrimSpace(string(site)), "PYTHONDONTWRITEBYTECODE=1", "CWC_TEST_PRIVATE_END=" + end}
			out, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(out), "private project PTY passed") {
				t.Fatalf("browser fixture: %v\n%s", err, out)
			}
			t.Log(strings.TrimSpace(string(out)))
		})
	}
}
