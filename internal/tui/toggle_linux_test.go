//go:build linux && !android

package tui

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

// A helper wearing the same executable and command line as a managed
// process. It only waits for its stdin pipe to close. No live Agent is used.
func TestMain(m *testing.M) {
	if os.Getenv("CWC_TUI_TEST_HELPER") == "1" && len(os.Args) >= 4 && os.Args[1] == "agent" {
		_, _ = os.Stdout.Write([]byte("ready"))
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}
	os.Exit(m.Run())
}

func TestDashboardStopsOnlyConfirmedUserUnit(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(exe, "agent", "--config", path, "--approval-mode=configured")
	child.Env = append(os.Environ(), "CWC_TUI_TEST_HELPER=1")
	pipe, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	ready, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pipe.Close(); _ = child.Wait() }()
	if _, err := io.ReadFull(ready, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	pid := child.Process.Pid
	if !managedProcessMatches(pid, path) || managedProcessMatches(pid, path+".other") || managedProcessMatches(os.Getpid(), path) {
		t.Fatal("wrong process, config, or session selected")
	}

	// Restrict PATH to this fixture. It records the action but cannot call a
	// real service manager, even if a test instruction is malformed.
	t.Setenv("PATH", dir)
	t.Setenv("FIXTURE", dir)
	t.Setenv("MAIN_PID", strconv.Itoa(pid))
	fake := `#!/bin/sh
[ "$1" = "--user" ] && [ "$3" = "chat-with-cli-agent.service" ] || exit 91
case "$2" in
  show)
    if [ -e "$FIXTURE/stopped" ]; then
        printf 'LoadState=not-found\nActiveState=inactive\n'
    else
        printf 'LoadState=loaded\nActiveState=active\nMainPID=%s\nInvocationID=%s\n' "$MAIN_PID" "$INVOCATION"
    fi ;;
  stop)
    printf '%s\n' "$*" >> "$FIXTURE/actions"
    [ "$FAIL_STOP" != "yes" ] || exit 3
    : > "$FIXTURE/stopped" ;;
  *) exit 92 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte(fake), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("INVOCATION", "old")
	s := managedState(path)
	if !s.Active || !s.Ready || !s.Installed || s.Instance == "" {
		t.Fatalf("unrecognized fixture: %+v", s)
	}
	t.Setenv("INVOCATION", "new")
	if stopManagedAgent(path, s.Instance) == nil {
		t.Fatal("stale confirmation allowed")
	}
	if _, err := os.Stat(filepath.Join(dir, "actions")); !os.IsNotExist(err) {
		t.Fatal("unexpected service command")
	}
	if wrong := managedState(path + ".other"); wrong.Ready || !wrong.Active {
		t.Fatal("different config enabled stop")
	}
	m := New(path)
	m.Update(snapshotMsg{service: managedState(path)})
	confirm := func() commandDoneMsg {
		t.Helper()
		m.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
		_, cmd := m.Update(tea.KeyPressMsg(tea.Key{Code: 'y', Text: "y"}))
		if cmd == nil {
			t.Fatal("missing stop command")
		}
		done := cmd().(commandDoneMsg)
		m.Update(done)
		m.Update(snapshotMsg{epoch: m.epoch, service: managedState(path)})
		return done
	}
	t.Setenv("FAIL_STOP", "yes")
	if fail := confirm(); fail.err == nil || !m.canStop() {
		t.Fatal("failed stop was presented as success")
	}
	t.Setenv("FAIL_STOP", "no")
	if done := confirm(); done.err != nil || m.canStop() || !m.data.service.Ready || m.data.service.Active {
		t.Fatalf("stop did not settle: %v %+v", done.err, m.data.service)
	}
	got, err := os.ReadFile(filepath.Join(dir, "actions"))
	want := strings.Repeat(fmt.Sprintf("--user stop %s\n", agentUnit), 2)
	if err != nil || string(got) != want {
		t.Fatalf("unexpected manager requests %q %v", got, err)
	}
}

func TestManagedUnitTransitions(t *testing.T) {
	for _, raw := range []string{
		"", "LoadState=loaded\nActiveState=activating", "LoadState=loaded\nActiveState=deactivating",
		"LoadState=loaded\nActiveState=active\nMainPID=0", "LoadState=masked\nActiveState=inactive",
	} {
		if systemdState(raw, "/fixture").Ready {
			t.Fatalf("enabled unsafe toggle for %q", raw)
		}
	}
	if s := systemdState("LoadState=loaded\nActiveState=inactive", "/fixture"); !s.Installed || !s.Ready || s.Active {
		t.Fatal("installed unit should be available on demand")
	}
}
