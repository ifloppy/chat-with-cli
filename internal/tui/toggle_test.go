package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/ifloppy/chat-with-cli/internal/config"
)

func dashboardFixture(t *testing.T, state serviceState) *Model {
	t.Helper()
	m := New(filepath.Join(t.TempDir(), "config.toml"))
	m.Update(snapshotMsg{config: config.Values{"agent.identity": "test-key"}, service: state})
	return m
}

func TestDashboardToggleAndRefreshBarrier(t *testing.T) {
	stopped := serviceState{Installed: true, Ready: true}
	running := serviceState{Installed: true, Ready: true, Active: true, Instance: "instance-one"}
	m := dashboardFixture(t, stopped)
	press := tea.MouseClickMsg{X: 3, Y: dashboardButtonRow, Button: tea.MouseLeft}
	enter := tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter})
	yes := tea.KeyPressMsg(tea.Key{Code: 'y', Text: "y"})
	assertButton := func(want string) {
		t.Helper()
		view := m.View()
		rows := strings.Split(ansi.Strip(view.Content), "\n")
		if view.MouseMode != tea.MouseModeCellMotion || !strings.Contains(rows[dashboardButtonRow], want) {
			t.Fatalf("dashboard action should show %q: %s", want, view.Content)
		}
	}
	assertButton("Start background Agent")
	if _, cmd := m.Update(tea.MouseClickMsg{X: 1, Y: dashboardButtonRow, Button: tea.MouseLeft}); cmd != nil {
		t.Fatal("click outside control started an Agent")
	}
	if _, cmd := m.Update(press); cmd == nil || !m.startingAgent {
		t.Fatal("first click did not request authorization")
	}
	assertButton("Starting")
	if _, cmd := m.Update(press); cmd != nil {
		t.Fatal("double click launched twice")
	}
	m.Update(commandDoneMsg{action: "Managed Agent start"})
	m.Update(snapshotMsg{service: stopped}) // A slow poll started before the launch.
	assertButton("Checking")
	m.Update(snapshotMsg{epoch: m.epoch, service: running, config: m.data.config})
	assertButton("Stop background Agent")
	if _, cmd := m.Update(press); cmd != nil || m.confirmStop == "" {
		t.Fatal("stop must require confirmation")
	}
	assertButton("y Confirm")
	if _, cmd := m.Update(press); cmd != nil || m.stoppingAgent {
		t.Fatal("second click confirmed a stop")
	}
	m.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeyEsc}))
	assertButton("Stop background Agent")
	m.Update(enter)
	if _, cmd := m.Update(yes); cmd == nil || !m.stoppingAgent {
		t.Fatal("confirmed stop not dispatched")
	}
	assertButton("Stopping")
	for _, msg := range []tea.Msg{press, enter, yes, tea.KeyPressMsg(tea.Key{Code: 'c', Text: "c"})} {
		if _, cmd := m.Update(msg); cmd != nil {
			t.Fatal("control reentered during stop")
		}
	}
	m.Update(commandDoneMsg{action: "Managed Agent stop"})
	m.Update(snapshotMsg{epoch: m.epoch - 1, service: running})
	assertButton("Checking")
	m.Update(snapshotMsg{epoch: m.epoch, service: stopped, config: m.data.config})
	assertButton("Start background Agent")
	if !strings.Contains(m.notice, "stopped") {
		t.Fatal("no stop feedback")
	}
}

func TestDashboardUnknownForegroundAndFailure(t *testing.T) {
	enter := tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter})
	yes := tea.KeyPressMsg(tea.Key{Code: 'y', Text: "y"})
	for _, state := range []serviceState{{}, {Installed: true}, {Label: "starting"}, {Label: "stopping"}} {
		m := dashboardFixture(t, state)
		for _, k := range []tea.KeyPressMsg{enter, {Code: 'c', Text: "c"}, {Code: 'm', Text: "m"}, {Code: 's', Text: "s"}} {
			if _, cmd := m.Update(k); cmd != nil || m.confirmStop != "" || m.confirmServiceStart {
				t.Fatal("unknown state must block start and stop")
			}
		}
	}
	m := dashboardFixture(t, serviceState{Ready: true})
	m.data.agentProcess = true
	if _, cmd := m.Update(enter); cmd != nil || m.page != 2 || m.stoppingAgent {
		t.Fatal("a foreground session must be view-only")
	}
	running := serviceState{Installed: true, Ready: true, Active: true, Instance: "a"}
	m = dashboardFixture(t, running)
	m.Update(enter)
	running.Instance = "b"
	m.Update(snapshotMsg{service: running})
	if _, cmd := m.Update(yes); cmd != nil || m.confirmStop != "" || !strings.Contains(m.notice, "canceled") {
		t.Fatal("stale confirmation survived service replacement")
	}
	m.Update(enter)
	m.Update(yes)
	m.Update(commandDoneMsg{action: "Managed Agent stop", err: os.ErrPermission})
	m.Update(snapshotMsg{epoch: m.epoch, service: running})
	if !m.canStop() || !strings.Contains(m.notice, os.ErrPermission.Error()) {
		t.Fatal("failed stop must report the error and keep the observed running state")
	}
}
