package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/ifloppy/chat-with-cli/internal/config"
	"github.com/ifloppy/chat-with-cli/internal/mcpgateway"
)

func TestMCPQuickAddToggleAndDelete(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	m := New(path)
	m.input = true
	m.addInput.SetValue("example http http://127.0.0.1:3000/mcp")
	m.addServer()
	if m.input {
		t.Fatal("input did not close after valid add")
	}
	r, err := mcpgateway.Load(m.path)
	if err != nil || !r.Servers["example"].Enabled {
		t.Fatalf("add: %#v %v", r, err)
	}
	m.changeSelected("enable")
	r, _ = mcpgateway.Load(m.path)
	if r.Servers["example"].Enabled {
		t.Fatal("enable toggle did not disable")
	}
	m.changeSelected("expose")
	r, _ = mcpgateway.Load(m.path)
	if r.Servers["example"].Expose {
		t.Fatal("expose toggle did not hide")
	}
	m.changeSelected("remove")
	r, _ = mcpgateway.Load(m.path)
	if len(r.Servers) != 0 {
		t.Fatal("remove did not remove entry")
	}
	if !m.View().AltScreen {
		t.Fatal("TUI must use alternate screen")
	}
}

func TestTUIInvalidMCPInputIsNotPersisted(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "config.toml"))
	m.input = true
	m.addInput.SetValue("invalid")
	m.addServer()
	if !m.input || !strings.Contains(m.notice, "Use:") {
		t.Fatalf("expected validation error: %#v", m)
	}
	if _, err := os.Stat(m.path); !os.IsNotExist(err) {
		t.Fatalf("unexpected registry creation: %v", err)
	}
}

func TestConnectingWhenAgentMayBeRunningIsBlocked(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "config.toml"))
	m.data.agentProcess = true
	_, cmd := m.Update(tea.KeyPressMsg(tea.Key{Code: 'c', Text: "c"}))
	if cmd != nil || !strings.Contains(m.notice, "already running") {
		t.Fatalf("duplicate connect not blocked: %q command=%v", m.notice, cmd)
	}
}

func TestServiceStartRequiresConfirmation(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "config.toml"))
	m.initialized = true
	m.data.service = serviceState{Installed: true, Ready: true}
	if nativeAgentBackend {
		_, cmd := m.Update(tea.KeyPressMsg(tea.Key{Code: 's', Text: "s"}))
		if cmd != nil || m.confirmServiceStart || !strings.Contains(m.notice, "No systemd") {
			t.Fatal("Android must not invoke systemd")
		}
		return
	}
	_, cmd := m.Update(tea.KeyPressMsg(tea.Key{Code: 's', Text: "s"}))
	if cmd != nil || !m.confirmServiceStart {
		t.Fatalf("start was not gated: %v", cmd)
	}
	_, cmd = m.Update(tea.KeyPressMsg(tea.Key{Code: 'n', Text: "n"}))
	if cmd != nil || m.confirmServiceStart {
		t.Fatal("start cancellation failed")
	}
}

func TestDashboardOffersOneNextStepAndDoesNotAutostart(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	m := New("")
	if m.configPath != filepath.Join(dir, "chat-with-cli", "config.toml") {
		t.Fatal("dashboard and CLI must use the same config")
	}
	enter := tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter})
	if _, cmd := m.Update(enter); cmd != nil {
		t.Fatal("must wait for a workstation snapshot")
	}
	m.Update(snapshotMsg{})
	if key, _ := m.dashboardAction(); key != "o" {
		t.Fatal("unconfigured dashboard should open setup")
	}
	if _, cmd := m.Update(enter); cmd == nil || m.startingAgent {
		t.Fatal("setup must not directly start a connection")
	}
	m.Update(commandDoneMsg{action: "Workstation setup"})
	m.Update(snapshotMsg{epoch: m.epoch, config: config.Values{"agent.identity": "test-key"}, service: serviceState{Ready: true}})
	if key, _ := m.dashboardAction(); key != "c" || m.startingAgent {
		t.Fatal("saved settings should require a separate, explicit start")
	}
	if _, cmd := m.Update(enter); cmd == nil || !m.startingAgent {
		t.Fatal("configured workstation should request authorization")
	}
	if _, cmd := m.Update(enter); cmd != nil {
		t.Fatal("Enter should not queue a duplicate launch")
	}
	m.Update(managedAuthorizationMsg{err: os.ErrPermission})
	if m.startingAgent || !strings.Contains(m.notice, "Manual") {
		t.Fatal("failed authorization must offer manual retry")
	}
	if _, cmd := m.Update(tea.KeyPressMsg(tea.Key{Code: 'm', Text: "m"})); cmd == nil || !m.startingAgent {
		t.Fatal("manual retry was not available")
	}
	m.Update(commandDoneMsg{action: "Managed Agent start"})
	m.Update(snapshotMsg{epoch: m.epoch, agentProcess: true})
	if _, cmd := m.Update(enter); cmd != nil || m.page != 2 || m.startingAgent {
		t.Fatal("Enter for a foreground session must show logs rather than reconnect")
	}
}

func TestClientProcessNames(t *testing.T) {
	for name, wanted := range map[string]bool{
		"cwc": true, "chat-with-cli": true, "cwc-editor": false, "not-cwc": false,
	} {
		if isClientName(name) != wanted {
			t.Errorf("unexpected process match for %q", name)
		}
	}
}
