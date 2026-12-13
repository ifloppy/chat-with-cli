package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/ifloppy/chat-with-cli/internal/agent"
	"github.com/ifloppy/chat-with-cli/internal/config"
	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"github.com/ifloppy/chat-with-cli/internal/engine"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
)

func workbenchSetupFixture(t *testing.T) (string, func(...string) config.Values) {
	t.Helper()
	root := t.TempDir()
	path := filepath.Join(root, "agent.toml")
	args := []string{"--config", path, "--relay", "https://relay.example.test", "--device", "disposable",
		"--root", t.TempDir(), "--state-dir", filepath.Join(root, "state"), "--credentials", filepath.Join(root, "credentials.json")}
	return path, func(extra ...string) config.Values {
		t.Helper()
		if err := runAgentSetup(append(args, extra...)); err != nil {
			t.Fatal(err)
		}
		v, err := config.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func workbenchSelection(t *testing.T, v config.Values, args ...string) (*flag.FlagSet, workbenchAgentOptions, string) {
	t.Helper()
	fs := flag.NewFlagSet("agent", flag.ContinueOnError)
	opts := addWorkbenchAgentFlags(fs)
	profile := fs.String("profile", v.String("", "agent.profile"), "")
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	return fs, opts, *profile
}

func TestWorkbenchExplicitAllSetupAndOverrides(t *testing.T) {
	path, setup := workbenchSetupFixture(t)
	check := func(v config.Values, terminal, desktop bool, args ...string) {
		t.Helper()
		fs, opts, profile := workbenchSelection(t, v, args...)
		if opts[0].enabled(fs, v, profile) != terminal || opts[1].enabled(fs, v, profile) != desktop {
			t.Fatalf("unexpected selection for profile=%s args=%v; want terminal=%v desktop=%v", profile, args, terminal, desktop)
		}
	}
	v := setup("--profile", "all")
	supported := workbenchPlatform()
	check(v, supported, supported)
	check(v, false, false, "--profile=read-only")
	check(v, false, supported, "--workbench-terminal=false")
	check(v, supported, false, "--workbench-desktop=false")
	check(v, false, false, "--workbench-terminal=false", "--workbench-desktop=false")
	if _, ok := v.Raw("agent.workbench_terminal", "agent.workbench_desktop"); ok {
		t.Fatal("profile defaults were materialized as explicit permission")
	}
	v = setup("--profile=read-write", "--force")
	check(v, false, false)
	if _, ok := v.Raw(workbenchProfileKey); ok {
		t.Fatal("profile consent survived downgrade")
	}
	v = setup("--profile=full", "--force", "--workbench-terminal=false")
	check(v, false, supported)
	v = setup("--profile=all", "--force")
	check(v, false, supported)
	check(v, false, true, "--profile=all")
	v = setup("--profile=all", "--force", "--workbench-desktop=true")
	v = setup("--profile=read-only", "--force")
	check(v, false, true) // Only the explicit, independent desktop choice survives.
	check(v, false, false, "--workbench-desktop=false")

	// Simulate a pre-upgrade file. Neither a wizard default nor replaying
	// settings for a new identity counts as a fresh All selection.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var legacy []string
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "workbench_") {
			legacy = append(legacy, strings.Replace(line, `profile = "read-only"`, `profile = "all"`, 1))
		}
	}
	if err := os.WriteFile(path, []byte(strings.Join(legacy, "\n")), 0600); err != nil {
		t.Fatal(err)
	}
	read := func() config.Values {
		t.Helper()
		current, err := config.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		return current
	}
	check(read(), false, false)
	legacyValues := read()
	legacyValues["agent.workbench_terminal"] = "invalid"
	check(legacyValues, false, true, "--profile=all")
	check(read(), true, true, "--profile=all")
	if _, _, err := rotateConfiguredAgentIdentity(path); err != nil {
		t.Fatal(err)
	}
	check(read(), false, false)
	for i, choice := range []string{"", "A", "", "R"} {
		input := "\n\n\n" + choice + "\n\n\n"
		if err := interactiveAgentSetupAt(bufio.NewReader(strings.NewReader(input)), io.Discard, path); err != nil {
			t.Fatal(err)
		}
		current := read()
		want := supported && (i == 1 || i == 2)
		check(current, want, want)
	}
}

func TestWorkbenchDefaultsFailIndependently(t *testing.T) {
	id, err := deviceidentity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, mode, token string
		missing           bool
	}{
		{"signed", approvalConfigured, "", false},
		{"legacy", approvalConfigured, "fixture", false},
		{"unsigned", approvalConfigured, "", true},
		{"ask", approvalAsk, "", false},
		{"allow-all", approvalAllowAll, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs, opts, profile := workbenchSelection(t, nil, "--profile=all")
			client := &agent.Client{Identity: id, DeviceID: id.ID(), Token: tc.token}
			if tc.missing {
				client.Identity = nil
			}
			attempts := 0
			opts[0].open = func() (protocol.WorkbenchHandler, error) {
				attempts++
				return nil, errors.New("fixture: missing isolation runtime")
			}
			opts[1].open = func() (protocol.WorkbenchHandler, error) {
				attempts++
				return func(context.Context, json.RawMessage) (json.RawMessage, error) { return nil, nil }, nil
			}
			if err := opts.configure(fs, client, tc.mode, profile, nil); err != nil {
				t.Fatal(err)
			}
			if tc.name == "signed" && workbenchPlatform() {
				if attempts != 2 || len(client.Workbench) != 1 || client.Workbench[protocol.WorkbenchDesktop] == nil {
					t.Fatal("one failed provider blocked the independent provider or was advertised")
				}
			} else if attempts != 0 || len(client.Workbench) != 0 {
				t.Fatal("ineligible device probed or advertised a provider")
			}
		})
	}
}

func TestWorkbenchAllAgentHello(t *testing.T) {
	if os.Getenv("CWC_WORKBENCH_LINUX_TEST") != "1" || os.Getenv("CWC_PRIVATE_DISPLAY_TEST") != "1" || !workbenchPlatform() {
		t.Skip("requires explicit Linux provider tests")
	}
	_, setup := workbenchSetupFixture(t)
	v := setup("--profile=all")
	id, err := deviceidentity.Load(v.String("", "agent.identity"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name              string
		flags             []string
		terminal, desktop bool
	}{
		{"both", nil, true, true},
		{"terminal", []string{"--workbench-desktop=false"}, true, false},
		{"desktop", []string{"--workbench-terminal=false"}, false, true},
		{"restricted", []string{"--profile=read-only"}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const token, challenge = "disposable", "ephemeral-signed-test-challenge-1234567890"
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			hello := make(chan protocol.AgentCapabilities, 1)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/challenge") {
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"challenge": challenge, "expires_in": 30})
					return
				}
				resource := "http://" + r.Host + r.URL.EscapedPath()
				if r.Header.Get(deviceidentity.HeaderChallenge) != challenge ||
					!deviceidentity.VerifyProof(id.PublicKey(), resource, deviceidentity.TokenFingerprint(token), challenge, r.Header.Get(deviceidentity.HeaderProof)) {
					http.Error(w, "bad fixture proof", http.StatusUnauthorized)
					return
				}
				conn, err := websocket.Accept(w, r, nil)
				if err != nil {
					return
				}
				defer conn.CloseNow()
				_, raw, err := conn.Read(ctx)
				var msg protocol.Request
				var caps protocol.AgentCapabilities
				if err == nil && json.Unmarshal(raw, &msg) == nil && msg.Method == "agent_hello" && json.Unmarshal(msg.Args, &caps) == nil {
					select {
					case hello <- caps:
					case <-ctx.Done():
					}
				}
			}))
			defer server.Close()
			eng, err := engine.New(engine.Config{Roots: []string{t.TempDir()}, StateDir: t.TempDir()})
			if err != nil {
				t.Fatal(err)
			}
			defer eng.Close()
			client := &agent.Client{Engine: eng, URL: server.URL, DeviceID: id.ID(), Identity: id,
				TokenProvider: func(context.Context) (string, error) { return token, nil }}
			fs, opts, profile := workbenchSelection(t, v, tc.flags...)
			start := time.Now()
			if err := opts.configure(fs, client, approvalConfigured, profile, v); err != nil {
				t.Fatal(err)
			}
			t.Logf("preflight %v", time.Since(start))
			done := make(chan struct{})
			go func() { defer close(done); _ = client.Run(ctx) }()
			select {
			case caps := <-hello:
				cancel()
				if slices.Contains(caps.Features, string(protocol.WorkbenchTerminal)) != tc.terminal ||
					slices.Contains(caps.Features, string(protocol.WorkbenchDesktop)) != tc.desktop {
					t.Errorf("unexpected advertised features: %v", caps.Features)
				}
			case <-ctx.Done():
				t.Error("did not receive signed agent hello")
			}
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("fixture agent did not stop")
			}
		})
	}
}
