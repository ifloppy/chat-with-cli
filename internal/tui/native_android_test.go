package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNativeAgentEarlyExitAndLogs(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "test-agent")
	// Android provides /system/bin/sh even outside the Termux shell.
	if err := os.WriteFile(exe, []byte("#!/system/bin/sh\necho startup-test\nexit 7\n"), 0700); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "config.toml")
	err := launchNativeAgent(exe, configPath)
	if err == nil || !strings.Contains(err.Error(), "exited during startup") {
		t.Fatalf("startup failure not detected: %v", err)
	}
	lines := readNativeAgentLogs(configPath, 10)
	if len(lines) != 1 || lines[0] != "startup-test" {
		t.Fatalf("unexpected logs: %v", lines)
	}
	info, err := os.Stat(filepath.Join(dir, "agent-runtime.log"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("private log mode: %v %v", info, err)
	}
}

func TestNativeRuntimeLogRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "agent-runtime.log")); err != nil {
		t.Fatal(err)
	}
	got := readNativeAgentLogs(filepath.Join(dir, "config.toml"), 10)
	if len(got) != 1 || !strings.Contains(got[0], "Cannot open") {
		t.Fatalf("symlink accepted: %v", got)
	}
}
