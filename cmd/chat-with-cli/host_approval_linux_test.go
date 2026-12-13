//go:build linux && !android

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/ifloppy/chat-with-cli/internal/config"
	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
)

func TestDeviceApprovalSettings(t *testing.T) {
	if !workbenchPlatform() {
		t.Skip("unsupported host platform")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.toml")
	keyPath := filepath.Join(dir, "key")
	key, err := deviceidentity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if err := key.Save(keyPath); err != nil {
		t.Fatal(err)
	}
	const origin, owner = "https://fixture.invalid", "fixture-owner"
	configValues := map[string]any{
		"agent.device_id": key.ID(), "agent.identity": keyPath, "agent.relay_url": origin, "agent.profile": "all",
		"agent.host_terminal": true, "agent.host_terminal_owner": owner,
		"agent.host_desktop": true, "agent.host_desktop_owner": owner, "agent.host_desktop_origin": origin,
	}
	persist := func() {
		t.Helper()
		if err := config.Write(path, configValues); err != nil {
			t.Fatal(err)
		}
	}
	persist()
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	run := func(name, mode string) error { return runAgentApproval([]string{"--config", path, name, mode}) }
	require := func(name, mode string) {
		t.Helper()
		if err := run(name, mode); err != nil {
			t.Fatal(err)
		}
	}
	terminal := localApproval(path, "terminal", origin, owner, key.ID())
	desktop := localApproval(path, "desktop", origin, owner, key.ID())
	if terminal() != "" || desktop() != "" {
		t.Fatal("existing profile acquired approval")
	}
	if run("terminal", "yes") == nil || run("all", "auto") == nil {
		t.Fatal("ambiguous permission accepted")
	}
	require("terminal", "auto")
	first := terminal()
	require("terminal", "auto")
	if terminal() != first {
		t.Fatal("repeating auto revoked an active grant")
	}
	if first == "" || desktop() != "" {
		t.Fatal("terminal setting crossed feature boundary")
	}
	for _, other := range []func() string{
		localApproval(path, "terminal", "https://different.invalid", owner, key.ID()),
		localApproval(path, "terminal", origin, "other", key.ID()),
		localApproval(path, "terminal", origin, owner, "different-id"),
	} {
		if other() != "" {
			t.Fatal("automatic grant escaped binding")
		}
	}
	require("desktop", "auto")
	second := desktop()
	if second == "" || second == first || terminal() != first {
		t.Fatal("feature generations not independent")
	}
	require("terminal", "ask")
	if terminal() != "" || desktop() != second {
		t.Fatal("did not revoke just terminal")
	}
	require("terminal", "auto")
	if terminal() == "" || terminal() == first {
		t.Fatal("old session could survive a rapid ask/auto")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("primary configuration changed")
	}
	file := approvalPath(path, "terminal")
	st, err := os.Stat(file)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("private approval permissions")
	}
	if err := os.Chmod(file, 0644); err != nil {
		t.Fatal(err)
	}
	if terminal() != "" {
		t.Fatal("non-private file accepted")
	}
	if err := os.Chmod(file, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(file, file+".other"); err != nil {
		t.Fatal(err)
	}
	if terminal() != "" || run("terminal", "auto") == nil {
		t.Fatal("hardlinked grant accepted")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(file+".other", file); err != nil {
		t.Fatal(err)
	}
	if terminal() != "" || run("terminal", "auto") == nil {
		t.Fatal("symlinked grant accepted")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	require("desktop", "ask")
	for _, key := range []string{"agent.host_terminal", "agent.allow_exec", "agent.allow_file_write", "agent.allow_screen", "agent.allow_accessibility", "agent.allow_computer_use"} {
		value, present := configValues[key]
		configValues[key] = false
		persist()
		if run("terminal", "auto") == nil {
			t.Fatalf("enabled despite %s=false", key)
		}
		if present {
			configValues[key] = value
		} else {
			delete(configValues, key)
		}
	}
	configValues["agent.profile"] = "read-only"
	persist()
	if run("terminal", "auto") == nil || run("desktop", "auto") == nil {
		t.Fatal("read-only inherited controls")
	}
	configValues["agent.profile"] = "all"
	configValues["agent.host_desktop_origin"] = "https://different.invalid"
	persist()
	if run("desktop", "auto") == nil {
		t.Fatal("accepted a different desktop site")
	}
	configValues["agent.device_id"] = "0123456789abcdef0123456789abcdef"
	persist()
	if run("terminal", "auto") == nil {
		t.Fatal("accepted an unpaired identity")
	}
}
