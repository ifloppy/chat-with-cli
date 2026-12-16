//go:build linux

package oauthserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"github.com/ifloppy/chat-with-cli/internal/engine"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
)

type browserEngineFixture struct {
	server *Server
	engine *engine.Engine
	route  string
}

func (f browserEngineFixture) DeviceSupportsFeature(device, feature string) bool {
	return device == f.route && (feature == protocol.FeatureBrowserResources || feature == protocol.FeatureBrowserFiles)
}
func (f browserEngineFixture) BrowserDeviceCall(ctx context.Context, route, method string, raw json.RawMessage) (json.RawMessage, error) {
	ctx, done, err := f.server.BeginDeviceCall(ctx, route, method)
	if err != nil {
		return nil, err
	}
	defer done()
	result, err := f.engine.Invoke(ctx, method, raw)
	if err != nil {
		return nil, err
	}
	return json.Marshal(result)
}

func TestBrowserDeviceChromium(t *testing.T) {
	if os.Getenv("CWC_BROWSER_DEVICE_TEST") != "1" {
		t.Skip("set CWC_BROWSER_DEVICE_TEST=1 with Python Playwright and Chromium")
	}
	f := newControlFixture(t, false)
	s := f.server
	identity, err := deviceidentity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	route := "id/" + identity.ID()
	s.mu.Lock()
	s.devices[route] = f.owner.ID
	d := s.ensureDeviceRecordLocked(route, f.owner.ID)
	d.DevicePublicKey = deviceidentity.EncodePublicKey(identity.PublicKey())
	d.DisplayName = "Disposable browser device"
	s.deviceRecords[route] = d
	s.mu.Unlock()
	owner, err := s.createSession(f.owner)
	if err != nil {
		t.Fatal(err)
	}
	guest, err := s.createSession(f.guest)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "pictures"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "pictures", "photo.txt"), []byte("private file content"), 0600); err != nil {
		t.Fatal(err)
	}
	eng, err := engine.New(engine.Config{Roots: []string{root}, StateDir: t.TempDir(), AllowBrowserFiles: true})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	mux := http.NewServeMux()
	s.RegisterRoutes(mux)
	p := newBrowserDevicePage(s, browserEngineFixture{s, eng, route})
	mux.Handle("GET /account/device-tools/{id}", p)
	mux.Handle("POST /account/device-tools/{id}", p)
	srv := httptest.NewUnstartedServer(SecurityHeaders(mux))
	defer srv.Close()
	s.base.Scheme, s.base.Host = "https", srv.Listener.Addr().String()
	srv.StartTLS()
	cmd := exec.CommandContext(t.Context(), "python3", "../../scripts/test-device-tools-browser.py")
	cmd.Env = append(os.Environ(), "CWC_BROWSER_DEVICE_URL="+srv.URL, "CWC_BROWSER_DEVICE_ID="+identity.ID(),
		"CWC_BROWSER_DEVICE_COOKIE="+sessionCookie, "CWC_BROWSER_DEVICE_OWNER="+owner, "CWC_BROWSER_DEVICE_GUEST="+guest, "CWC_BROWSER_DEVICE_ROOT="+root)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("headless device tools failed: %v\n%s", err, output)
	} else {
		t.Log(string(output))
	}
}
