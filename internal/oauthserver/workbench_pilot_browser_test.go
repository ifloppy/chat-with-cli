package oauthserver

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"

	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
	"github.com/ifloppy/chat-with-cli/internal/relay"
)

// An opt-in test of real form navigation in a fresh headless browser, with
// disposable accounts and a loopback-only TLS Relay fixture.
func TestWorkbenchPilotBrowser(t *testing.T) {
	if os.Getenv("CWC_WORKBENCH_BROWSER_TEST") != "1" {
		t.Skip("set CWC_WORKBENCH_BROWSER_TEST=1 with Python Playwright and Chromium")
	}
	f := newControlFixture(t, false)
	s := f.server
	d, err := deviceidentity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	route := "id/" + d.ID()
	s.mu.Lock()
	s.devices[route] = f.owner.ID
	rec := s.ensureDeviceRecordLocked(route, f.owner.ID)
	rec.DevicePublicKey = deviceidentity.EncodePublicKey(d.PublicKey())
	rec.DisplayName = "Disposable workbench"
	s.deviceRecords[route] = rec
	share := s.deviceShares[deviceShareKey(controlTestRoute, f.guest.ID)]
	share.Route, share.ID = route, randomToken(24)
	s.deviceShares[deviceShareKey(route, f.guest.ID)] = share
	s.mu.Unlock()

	mux := http.NewServeMux()
	s.RegisterRoutes(mux)
	advertiseWorkbenchFixture(s, route, protocol.WorkbenchTerminal)
	fixture := httptest.NewUnstartedServer(SecurityHeaders(mux))
	defer fixture.Close()
	s.base.Scheme, s.base.Host = "https", fixture.Listener.Addr().String()
	if err := s.RegisterWorkbenchPilot(mux, relay.NewBroker(), WorkbenchPilotConfig{Terminal: true, Desktop: true}); err != nil {
		t.Fatal(err)
	}
	fixture.StartTLS()

	makeSession := func(u User) string {
		t.Helper()
		value, err := s.createSession(u)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}

	cmd := exec.CommandContext(t.Context(), "python3", "../../scripts/test-workbench-browser.py")
	cmd.Env = append(os.Environ(),
		"CWC_WORKBENCH_TEST_ORIGIN="+fixture.URL,
		"CWC_WORKBENCH_TEST_COOKIE="+sessionCookie,
		"CWC_WORKBENCH_TEST_OWNER="+makeSession(f.owner),
		"CWC_WORKBENCH_TEST_GUEST="+makeSession(f.guest),
		"CWC_WORKBENCH_TEST_TARGET="+f.guest.Username,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("headless workbench pilot failed: %v\n%s", err, out)
	}
	fmt.Print(string(out))
}
