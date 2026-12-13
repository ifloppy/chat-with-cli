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
	runPTYBrowser(t, false)
}

func TestHostPTYBrowser(t *testing.T) {
	runPTYBrowser(t, true)
}

func runPTYBrowser(t *testing.T, host bool) {
	if host && os.Getenv("CWC_HOST_PTY_TEST") != "1" {
		t.Skip("requires explicit opt-in to isolated Linux host shell fixture")
	}
	if !host && os.Getenv("CWC_PRIVATE_PTY_TEST") != "1" || os.Getenv("CWC_WORKBENCH_BROWSER_TEST") != "1" {
		t.Skip("requires explicit opt-in, systemd user scopes, bubblewrap, Landlock, Chromium, Vim and Playwright")
	}
	budget := 150 * time.Second
	if host {
		// The three preapproval cases also run Chromium, Vim and a full
		// systemd-scope teardown instead of skipping the real PTY exercise.
		budget = 195 * time.Second
	}
	ctx, cancel := context.WithTimeout(t.Context(), budget)
	defer cancel()
	tmp := t.TempDir()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	overlay, err := json.Marshal(map[string]map[string]string{"Replace": {
		filepath.Join(dir, "..", "engine", "host_pty_device.go"):      filepath.Join(dir, "testdata", "host_pty_device.go"),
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
	ends := []string{"revoke", "disconnect", "logout"}
	if host {
		ends = append(ends, "localstop", "kill", "browserstop", "pending", "auto-localstop", "auto-disable", "auto-revoke")
	}
	if sel := os.Getenv("CWC_HOST_PTY_CASE"); host && sel != "" {
		ends = []string{sel}
	}
	for _, end := range ends {
		t.Run(end, func(t *testing.T) {
			cmd := exec.CommandContext(ctx, cli, "test-private-pty-loopback")
			cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8", "HOME=" + tmp, "PYTHONPATH=" + strings.TrimSpace(string(site)), "PYTHONDONTWRITEBYTECODE=1", "CWC_TEST_PRIVATE_END=" + strings.TrimPrefix(end, "auto-")}
			if host && strings.HasPrefix(end, "auto-") {
				cmd.Env = append(cmd.Env, "CWC_TEST_AUTO=1")
			}
			want := "private project PTY passed"
			if host {
				cmd.Env = append(cmd.Env, "CWC_TEST_HOST_MODE=1")
				want = "owner host PTY passed"
			}
			out, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(out), want) {
				t.Fatalf("browser fixture: %v\n%s", err, out)
			}
			t.Log(strings.TrimSpace(string(out)))
		})
	}
}
