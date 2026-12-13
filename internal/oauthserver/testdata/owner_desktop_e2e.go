//go:build linux && !android

package oauthserver

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/ifloppy/chat-with-cli/internal/agent"
	"github.com/ifloppy/chat-with-cli/internal/authzctx"
	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"github.com/ifloppy/chat-with-cli/internal/engine"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
	"github.com/ifloppy/chat-with-cli/internal/relay"
)

func TestCurrentDesktopPrivateLink(t *testing.T) {
	if os.Getenv("CWC_CURRENT_DESKTOP_FIXTURE") != "1" || os.Getenv("XDG_RUNTIME_DIR") != "/run/test" || os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "" {
		t.Fatal("requires isolated consent fixture")
	}
	t.Setenv("XDG_SESSION_TYPE", "wayland")
	for _, mode := range []string{"stop", "deny", "portal-denied", "logout", "site-stop", "site-deny", "site-portal-denied", "site-logout", "site-abort", "site-auto-localstop", "site-auto-portal-denied", "site-auto-disable"} {
		t.Run(mode, func(t *testing.T) { exercisePrivateDisplay(t, mode) })
	}
}

func exercisePrivateDisplay(t *testing.T, mode string) {
	t.Helper()
	host := strings.HasPrefix(mode, "site-")
	fullMode := mode
	mode = strings.TrimPrefix(mode, "site-")
	instance, method := ModePrivate, protocol.OwnerDesktopMethod
	if host {
		instance, method = ModePublic, protocol.HostDesktopMethod
	}
	t.Setenv("CWC_QT_ACTION", mode)
	auto := host && strings.HasPrefix(mode, "auto-")
	mode = strings.TrimPrefix(mode, "auto-")
	marker := t.TempDir() + "/stop"
	t.Setenv("CWC_QT_LOCAL_STOP", marker)
	events := engine.FixtureSelectedMonitor(t, mode == "portal-denied")
	mux := http.NewServeMux()
	ts := httptest.NewUnstartedServer(SecurityHeaders(mux))
	defer ts.Close()
	const password = "test-only-fixture-owner0123"
	s, err := New(Config{PublicURL: "https://" + ts.Listener.Addr().String(), Mode: instance, ModeConfigured: true,
		EnforceSingleWriter: true, OwnerPassword: password, StateDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	b := relay.NewBroker()
	b.SetAgentConnectionAuthorizer(func(route, hash string) bool { return s.VerifyAgentConnection(hash, route) })
	b.SetCallGuard(s.BeginDeviceCall)
	b.SetTrafficObserver(s.RecordRelayTraffic)
	s.SetAgentSessionResetter(b.DisconnectDevice)
	s.RegisterRoutes(mux)
	mux.Handle("GET /agent/id/{id}/challenge", s.AgentChallengeHandler())
	mux.Handle("/agent/id/{id}", s.ProtectScopedResource("agent:connect", b.AgentHandler()))
	key, err := deviceidentity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	route := "id/" + key.ID()
	s.mu.Lock()
	owner := s.usernames["owner"]
	if host {
		u, err := s.createUserLocked("owner", password, true)
		if err != nil {
			s.mu.Unlock()
			t.Fatal(err)
		}
		owner = u.ID
	}
	guest, err := s.createUserLocked("guest", "test-only-guest-identity123")
	s.clients["desktop-fixture"] = Client{ID: "desktop-fixture", Approved: true, DeviceID: key.ID(), DevicePublicKey: deviceidentity.EncodePublicKey(key.PublicKey()), DeviceKeyVerified: true}
	resource := s.absolute("/agent/" + route)
	var token string
	if err == nil {
		err = s.authorizeResourceLocked(owner, "desktop-fixture", resource)
	}
	if err == nil && host {
		record := s.deviceRecords[route]
		record.DisplayName = "Office laptop"
		s.deviceRecords[route] = record
	}
	if err == nil {
		token, _, _, err = s.issueTokensLocked("desktop-fixture", owner, resource, "agent:connect offline_access")
	}
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	guestID, err := s.createSession(guest)
	if err != nil {
		t.Fatal(err)
	}
	if host {
		s.SetDeviceStatusProvider(func() map[string]DeviceStatus {
			st := b.DeviceStatuses()[route]
			return map[string]DeviceStatus{route: {Device: route, Online: st.Online, ConnectionID: st.ConnectionID, Capabilities: st.Capabilities, ConnectedAt: st.ConnectedAt}}
		})
		if err = s.RegisterWorkbenchPilot(mux, b, WorkbenchPilotConfig{Terminal: true, Desktop: true}); err != nil {
			t.Fatal(err)
		}
		if err = s.RegisterHostDesktop(mux, b, HostDesktopConfig{Enabled: true, OwnerID: owner, Route: route, Origin: s.absolute("")}); err != nil {
			t.Fatal(err)
		}
	} else if err = s.RegisterPrivateDesktop(mux, b, PrivateDesktopConfig{Enabled: true, OwnerID: owner, Route: route}); err != nil {
		t.Fatal(err)
	}
	ts.StartTLS()
	old := http.DefaultTransport
	http.DefaultTransport = ts.Client().Transport
	defer func() { http.DefaultTransport = old }()
	pin := sha256.Sum256(ts.Certificate().RawSubjectPublicKeyInfo)
	state := t.TempDir()
	e, err := engine.New(engine.Config{Roots: []string{t.TempDir()}, StateDir: state, AllowComputerControl: true, AllowScreen: true, KillSwitchPath: state + "/STOP"})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	client := agent.Client{Engine: e, URL: ts.URL, DeviceID: key.ID(), Identity: key,
		TokenProvider: func(context.Context) (string, error) { return token, nil }, PrivateDesktop: &agent.PrivateDesktopConfig{OwnerID: owner}}
	if host {
		client.PrivateDesktop = nil
		client.HostDesktop = &agent.HostDesktopConfig{OwnerID: owner, Origin: ts.URL}
		if auto {
			client.HostDesktop.AutoApprove = func() string {
				if mode == "disable" {
					if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
						return ""
					}
				}
				return "fixture"
			}
		}
	}
	ended := make(chan error, 1)
	go func() { ended <- client.Run(ctx) }()
	deadline := time.Now().Add(4 * time.Second)
	for !b.DeviceSupportsFeature(route, method) {
		select {
		case err := <-ended:
			t.Fatal("private Agent rejected", err)
		case <-time.After(10 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatal("no dedicated signed socket")
		}
	}
	original := b.DeviceStatuses()[route].ConnectionID
	defer b.EndOwnerDesktop(route, original)
	ordinary := func() error {
		_, err := b.Call(authzctx.WithUserID(ctx, owner), route, "system_info", []byte("{}"))
		return err
	}
	if host {
		if err := ordinary(); err != nil {
			t.Fatal("ordinary Agent offline before browser", err)
		}
		for _, op := range []string{protocol.HostDesktopMethod, protocol.OwnerDesktopMethod, protocol.HostShellMethod} {
			if _, err := b.Call(authzctx.WithUserID(ctx, owner), route, op, []byte("{}")); err == nil {
				t.Fatal("host authority exposed as MCP")
			}
		}
		mux.HandleFunc("GET /fixture/check-exclusive", func(w http.ResponseWriter, _ *http.Request) {
			if err := ordinary(); err == nil || !strings.Contains(err.Error(), "desktop in use") {
				w.WriteHeader(409)
				return
			}
			nonce, err := s.issueAgentChallenge(resource, tokenKey(token), time.Now().UTC())
			if err != nil {
				w.WriteHeader(500)
				return
			}
			sig, err := key.SignProof(resource, token, nonce)
			if err != nil {
				w.WriteHeader(500)
				return
			}
			headers := http.Header{}
			headers.Set("Authorization", "Bearer "+token)
			headers.Set(deviceidentity.HeaderChallenge, nonce)
			headers.Set(deviceidentity.HeaderProof, sig)
			dup, reply, err := websocket.Dial(ctx, "wss"+strings.TrimPrefix(resource, "https"), &websocket.DialOptions{HTTPClient: ts.Client(), HTTPHeader: headers})
			if err == nil || dup != nil || reply == nil || reply.StatusCode != 409 || b.DeviceStatuses()[route].ConnectionID != original {
				if dup != nil {
					dup.CloseNow()
				}
				w.WriteHeader(409)
				return
			}
			w.WriteHeader(204)
		})
	} else {
		// A second signed connection must not silently replace the first.
		for _, suffix := range []string{"", protocol.DesktopSocketSuffix} {
			nonce, err := s.issueAgentChallenge(resource, tokenKey(token), time.Now().UTC())
			if err != nil {
				t.Fatal(err)
			}
			sig, err := key.SignProof(resource, token, nonce)
			if err != nil {
				t.Fatal(err)
			}
			h := http.Header{}
			h.Set("Authorization", "Bearer "+token)
			h.Set(deviceidentity.HeaderChallenge, nonce)
			h.Set(deviceidentity.HeaderProof, sig)
			duplicate, reply, err := websocket.Dial(ctx, "wss"+strings.TrimPrefix(resource, "https")+suffix, &websocket.DialOptions{HTTPClient: ts.Client(), HTTPHeader: h})
			if err == nil || duplicate != nil || reply == nil || reply.StatusCode != 409 || !b.DesktopReserved(route, original) {
				t.Fatal("reserved device replaced")
			}
		}
		for _, op := range []string{"system_info", protocol.OwnerDesktopMethod, protocol.OwnerShellMethod} {
			if _, err := b.Call(authzctx.WithUserID(ctx, owner), route, op, []byte("{}")); err == nil {
				t.Fatal("MCP entered desktop")
			}
		}
	}
	browser := exec.CommandContext(ctx, "/usr/bin/node", "/test-browser.cjs", ts.URL, fullMode)
	browser.Env = []string{"PATH=/usr/bin", "XDG_RUNTIME_DIR=/run/test", "HOME=/home/test", "LANG=C.UTF-8",
		"TEST_PASSWORD=" + password, "TEST_PIN=" + base64.StdEncoding.EncodeToString(pin[:]), "GUEST=" + guestID, "TEST_STOP_MARKER=" + marker}
	out, err := browser.CombinedOutput()
	if err != nil {
		t.Fatalf("Chromium %s: %v %s", mode, err, out)
	}
	if host {
		until := time.Now().Add(3 * time.Second)
		for ordinary() != nil {
			if time.Now().After(until) {
				t.Fatal("ordinary Agent did not recover after stopping browser")
			}
			time.Sleep(time.Millisecond * 50)
		}
		if b.DeviceStatuses()[route].ConnectionID != original {
			t.Fatal("ordinary session was replaced")
		}
		cancel()
	}
	select {
	case err := <-ended:
		if !host && mode == "stop" && err != nil && !errors.Is(err, context.Canceled) {
			t.Fatal("unclean Agent stop", err)
		}
	case <-time.After(3500 * time.Millisecond):
		t.Fatal("Agent survived browser session")
	}
	if auto && mode == "portal-denied" && (len(events) == 0 || <-events != "portal-start") {
		t.Fatal("auto mode did not reach the system picker")
	}
	if mode == "stop" || mode == "logout" || mode == "disable" || mode == "localstop" {
		expected := []string{"pointer 800 500", "button 1", "button 0", "key a 1", "key a 0"}
		if host && mode == "stop" {
			expected = append(expected, "pointer 800 500", "right 1", "right 0", "ctrl 1", "key a 1", "key a 0", "ctrl 0",
				"ctrl 1", "shift 1", "key z 1", "key z 0", "shift 0", "ctrl 0", "pointer 800 500", "wheel 1", "pointer 800 500", "button 1", "pointer 825 512", "pointer 850 525", "pointer 875 538", "pointer 900 550", "button 0")
		}
		for _, want := range expected {
			select {
			case got := <-events:
				if got != want {
					t.Fatalf("expected %q, got %q", want, got)
				}
			default:
				t.Fatal("missing input", want)
			}
		}
	}
	if len(events) != 0 {
		t.Fatal("unexpected input")
	}
	if b.DesktopReserved(route, original) {
		t.Fatal("route still reserved")
	}
}
