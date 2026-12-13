// Only compiled by TestPrivatePTYBrowser's temporary overlay. Use the actual
// private OAuth server, signed Agent socket, owner-only routes and CLI PTY.
// Only enrollment data and the local user decision are synthetic.
package oauthserver

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/agent"
	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"github.com/ifloppy/chat-with-cli/internal/engine"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
	"github.com/ifloppy/chat-with-cli/internal/relay"
)

func init() {
	if len(os.Args) != 2 || os.Args[1] != "test-private-pty-loopback" {
		return
	}
	if err := runPrivateBrowser(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("Chromium → private OAuth → signed Agent → private project PTY passed")
	os.Exit(0)
}

func runPrivateBrowser() error {
	base, err := os.MkdirTemp("", "cwc-private-browser-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(base)
	project, state := filepath.Join(base, "project"), filepath.Join(base, "device-state")
	if err := os.Mkdir(project, 0700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(project, "fixture-source.txt"), []byte("device-side-marker\n"), 0600); err != nil {
		return err
	}
	e, err := engine.New(engine.Config{Roots: []string{project}, StateDir: state, AllowExec: true, AllowFileWrite: true, ExecSandbox: "landlock", MaxActiveTasks: 1})
	if err != nil {
		return err
	}
	defer e.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	mux := http.NewServeMux()
	srv := httptest.NewUnstartedServer(SecurityHeaders(mux))
	origin := "https://" + srv.Listener.Addr().String()
	if !strings.HasPrefix(origin, "https://127.0.0.1:") {
		srv.Close()
		return errors.New("fixture is not IPv4 loopback")
	}
	password := randomToken(32)
	s, err := New(Config{PublicURL: origin, Mode: ModePrivate, ModeConfigured: true, EnforceSingleWriter: true, OwnerPassword: password, StateDir: filepath.Join(base, "relay")})
	if err != nil {
		return err
	}
	defer s.Close()
	b := relay.NewBroker()
	b.SetCallGuard(s.BeginDeviceCall)
	b.SetAgentConnectionAuthorizer(func(route, hash string) bool { return s.VerifyAgentConnection(hash, route) })
	b.SetTrafficObserver(s.RecordRelayTraffic)
	s.SetAgentSessionResetter(b.DisconnectDevice)
	s.RegisterRoutes(mux)
	mux.Handle("GET /agent/id/{id}/challenge", s.AgentChallengeHandler())
	mux.Handle("/agent/id/{id}", s.ProtectScopedResource("agent:connect", b.AgentHandler()))
	key, err := deviceidentity.Generate()
	if err != nil {
		return err
	}
	route := "id/" + key.ID()
	var token string
	s.mu.Lock()
	owner := s.users[s.usernames["owner"]]
	guest, err := s.createUserLocked("guest", randomToken(24))
	s.clients["loopback"] = Client{ID: "loopback", Approved: true, DeviceID: key.ID(), DevicePublicKey: deviceidentity.EncodePublicKey(key.PublicKey()), DeviceKeyVerified: true}
	resource := s.absolute("/agent/" + route)
	if err == nil {
		err = s.authorizeResourceLocked(owner.ID, "loopback", resource)
	}
	if err == nil {
		token, _, _, err = s.issueTokensLocked("loopback", owner.ID, resource, "agent:connect offline_access")
	}
	s.mu.Unlock()
	if err != nil {
		return err
	}
	guestID, err := s.createSession(guest)
	if err != nil {
		return err
	}
	if err := s.RegisterPrivateTerminal(mux, b, PrivateTerminalConfig{Enabled: true, OwnerID: owner.ID, Route: route, ProjectWrite: true}); err != nil {
		return err
	}
	srv.StartTLS()
	defer srv.Close()
	// Only the disposable test CLI sees this trust root. No system changes.
	http.DefaultTransport = srv.Client().Transport
	cert := srv.Certificate()
	pin := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	ca := filepath.Join(base, "test-ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0600); err != nil {
		return err
	}

	var prompts atomic.Int32
	allow := make(chan bool, 1)
	a := agent.Client{Engine: e, URL: origin, Identity: key, DeviceID: key.ID(),
		TokenProvider: func(context.Context) (string, error) { return token, nil },
		PrivateTerminal: &agent.PrivateTerminalConfig{OwnerID: owner.ID, Root: project, AllowProjectWrite: true,
			Confirm: func(c context.Context, ch deviceidentity.OwnerChallenge) bool {
				if ch.Origin != origin || ch.Route != route || ch.OwnerID != owner.ID || !ch.AllowInput || !ch.ProjectWrite || ch.Purpose != deviceidentity.OwnerShell {
					return false
				}
				prompts.Add(1)
				select {
				case answer := <-allow:
					return answer
				case <-c.Done():
					return false
				}
			}},
	}
	stopped := make(chan struct{})
	go func() { defer close(stopped); _ = a.Run(ctx) }()
	defer func() { cancel(); b.DisconnectDevice(route); <-stopped }()
	until := time.Now().Add(5 * time.Second)
	for !b.DeviceSupportsFeature(route, protocol.OwnerShellMethod) {
		if time.Now().After(until) {
			return errors.New("signed Agent did not advertise private terminal")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := b.Call(ctx, route, protocol.OwnerShellMethod, nil); err == nil {
		return errors.New("MCP path accepted private method")
	}

	// The controlled decision is on an out-of-band pipe, not an HTTP API.
	cmd := exec.CommandContext(ctx, "python3", "../../scripts/test-private-pty-browser.py")
	cmd.Env = append(os.Environ(), "CWC_TEST_PRIVATE_URL="+origin, "CWC_TEST_PRIVATE_PASSWORD="+password,
		"CWC_TEST_GUEST="+guestID, "CWC_TEST_COOKIE="+sessionCookie, "NODE_EXTRA_CA_CERTS="+ca,
		"CWC_TEST_PRIVATE_PIN="+base64.StdEncoding.EncodeToString(pin[:]))
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	ack, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	events := bufio.NewScanner(out)
	for i, decision := range []string{"deny", "allow"} {
		if !events.Scan() || events.Text() != decision {
			return errors.New("expected local decision")
		}
		deadline := time.Now().Add(4 * time.Second)
		for prompts.Load() < int32(i+1) && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if prompts.Load() != int32(i+1) {
			return errors.New("expected exactly one local device prompt")
		}
		allow <- (decision == "allow")
		if _, err := fmt.Fprintln(ack, "confirmed"); err != nil {
			return err
		}
	}
	end := os.Getenv("CWC_TEST_PRIVATE_END")
	if !events.Scan() || events.Text() != end || prompts.Load() != 2 {
		return errors.New("missing end-of-session signal")
	}
	done := e.PrivatePTYFixtureDone()
	if done == nil {
		return errors.New("private PTY not running before revocation")
	}
	switch end {
	case "revoke":
		// Revoking the synthetic OAuth Agent token removes the signed socket.
		s.mu.Lock()
		delete(s.access, tokenKey(token))
		s.mu.Unlock()
		b.DisconnectDevice(route)
	case "disconnect":
		// Browser offline. Do not send a stop: the device heartbeat must expire.
	case "logout":
		// Browser already submitted a real, CSRF-checked /admin/logout.
	default:
		return errors.New("unknown session end")
	}
	select {
	case <-done:
	case <-time.After(7 * time.Second):
		return errors.New("private PTY survived cancellation or disconnect")
	}
	if _, err := fmt.Fprintln(ack, "revoked"); err != nil {
		return err
	}
	_ = ack.Close()
	if events.Scan() || events.Err() != nil {
		return errors.New("unexpected controller output")
	}
	if err := cmd.Wait(); err != nil {
		return err
	}
	saved, err := os.ReadFile(filepath.Join(project, "result.txt"))
	if err != nil || string(saved) != "browser-edit\n" {
		return errors.New("device did not observe the editor's saved file")
	}
	files, err := os.ReadDir(filepath.Join(state, "tasks"))
	if err != nil || len(files) != 0 {
		return errors.New("unexpected task journal")
	}
	return nil
}
