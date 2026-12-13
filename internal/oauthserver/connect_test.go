package oauthserver

import (
	"html"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConnectPlatformAndMCPGuides(t *testing.T) {
	dir := t.TempDir()
	s, err := New(Config{PublicURL: "https://relay.example", StateDir: dir, Mode: ModePublic})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	mux := http.NewServeMux()
	s.RegisterRoutes(mux)
	h := SecurityHeaders(mux)
	fetch := func(method, path string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(method, "https://relay.example"+path, nil))
		return rr
	}
	page := func() string {
		rr := fetch("GET", "/connect")
		if rr.Code != 200 {
			t.Fatalf("connect page status %d", rr.Code)
		}
		return html.UnescapeString(rr.Body.String())
	}
	body := page()
	for _, text := range []string{"id=\"linux\"", "id=\"windows\"", "id=\"android\"", "id=\"macos\"", "pkg install -y curl coreutils", `cwc_bin="$HOME/.local/bin/cwc"`, `cwc_bin="$HOME/.local/bin/chat-with-cli"`, "cwc_bin=cwc", "cwc_bin=chat-with-cli", `"$cwc_bin" connect --manual-oauth`, "Not natively supported", "Advanced settings", "Developer mode", "Add custom MCP server", "OAuth 2.0", "Streamable HTTP", "https://relay.example/mcp", "Claude", "codex mcp add", "This Relay does not host a Windows package.", "Public Relay warning"} {
		if !strings.Contains(body, text) {
			t.Errorf("missing guide content %q", text)
		}
	}
	if strings.Contains(body, "id=\"windows-install-command\"") {
		t.Fatal("unavailable package advertised")
	}
	if rr := fetch("GET", "/downloads/"+windowsPackageName); rr.Code != 404 {
		t.Fatalf("missing package: %d", rr.Code)
	}
	downloadDir := filepath.Join(dir, "downloads")
	if err = os.Mkdir(downloadDir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(downloadDir, windowsPackageName)
	const fixture = "zip-test-payload"
	if err = os.WriteFile(path, []byte(fixture), 0600); err != nil {
		t.Fatal(err)
	}
	body = page()
	for _, text := range []string{"id=\"windows-install-command\"", "data-copy-target=\"windows-install-command\"", "irm 'https://relay.example/install.ps1' | iex", "-Relay 'https://relay.example' -Foreground"} {
		if !strings.Contains(body, text) {
			t.Errorf("missing Windows installer content %q", text)
		}
	}
	rr := fetch("GET", "/downloads/"+windowsPackageName)
	if rr.Code != 200 || rr.Body.String() != fixture || rr.Header().Get("Content-Type") != "application/zip" || !strings.Contains(rr.Header().Get("Content-Disposition"), "attachment") || rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("package download: %d %+v %q", rr.Code, rr.Header(), rr.Body.String())
	}
	if rr = fetch("HEAD", "/downloads/"+windowsPackageName); rr.Code != 200 || rr.Body.Len() != 0 {
		t.Fatal("HEAD contract failed")
	}
	for _, p := range []string{"/downloads/", "/downloads/oauth-state.json", "/oauth-state.json", "/downloads/usage-state.json"} {
		if rr = fetch("GET", p); rr.Code != 404 {
			t.Errorf("unexpected publicly accessible path %s: %d", p, rr.Code)
		}
	}
	// A symlink must not make arbitrary state files publicly downloadable.
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(filepath.Join(dir, "oauth-state.json"), path); err != nil {
		t.Logf("symlink test skipped: %v", err)
		return
	}
	if rr = fetch("GET", "/downloads/"+windowsPackageName); rr.Code != 404 {
		t.Fatal("symlink followed")
	}
	if strings.Contains(page(), "id=\"windows-install-command\"") {
		t.Fatal("symlink advertised as Windows installer")
	}
}
