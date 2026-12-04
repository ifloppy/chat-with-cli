package oauthserver

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLocalUIAssetsAndMonetizationContract(t *testing.T) {
	s, err := New(Config{
		PublicURL:            "http://127.0.0.1:19301",
		StateDir:             t.TempDir(),
		Mode:                 ModePublic,
		AdSenseClientID:      "ca-pub-test",
		AdSenseSlot:          "1234567890",
		AdMobAppID:           "ca-app-pub-test~123",
		AdMobRewardUnitID:    "ca-app-pub-test/456",
		UsageUnlockEnabled:   true,
		UsageUnlockEndpoint:  "https://rewards.example/unlock",
		UsageMeteringEnabled: true,
		AdMobVerifierSecret:  "test-reward-secret",
		Version:              "test-version",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	mux := http.NewServeMux()
	s.RegisterRoutes(mux)
	h := SecurityHeaders(mux)
	for _, tc := range []struct {
		path, contentType, contains string
	}{
		{"/assets/app.css", "text/css", "--md-primary"},
		{"/assets/app.js", "application/javascript", "data-i18n"},
		{"/assets/material-web.js", "application/javascript", "md-filled-button"},
	} {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, s.absolute(tc.path), nil))
		if rr.Code != http.StatusOK || !strings.Contains(rr.Header().Get("Content-Type"), tc.contentType) || !strings.Contains(rr.Body.String(), tc.contains) {
			t.Fatalf("asset %s status=%d type=%q body contains %q=%v", tc.path, rr.Code, rr.Header().Get("Content-Type"), tc.contains, strings.Contains(rr.Body.String(), tc.contains))
		}
	}

	configResponse := httptest.NewRecorder()
	h.ServeHTTP(configResponse, httptest.NewRequest(http.MethodGet, s.absolute("/api/monetization/config"), nil))
	if configResponse.Code != http.StatusOK {
		t.Fatalf("monetization config status=%d body=%s", configResponse.Code, configResponse.Body.String())
	}
	var contract struct {
		AdSense struct {
			Enabled bool   `json:"enabled"`
			Client  string `json:"client_id"`
		} `json:"adsense"`
		AdMob struct {
			Enabled      bool   `json:"enabled"`
			AppID        string `json:"app_id"`
			RewardUnitID string `json:"reward_unit_id"`
		} `json:"admob"`
		UsageUnlock struct {
			Enabled      bool   `json:"enabled"`
			Endpoint     string `json:"endpoint"`
			Verification string `json:"verification"`
		} `json:"usage_unlock"`
	}
	if err := json.Unmarshal(configResponse.Body.Bytes(), &contract); err != nil {
		t.Fatal(err)
	}
	if !contract.AdSense.Enabled || contract.AdSense.Client != "ca-pub-test" || contract.AdMob.Enabled || contract.AdMob.AppID != "" || contract.AdMob.RewardUnitID != "" || contract.UsageUnlock.Enabled || contract.UsageUnlock.Endpoint != "" || contract.UsageUnlock.Verification != "parked" {
		t.Fatalf("unexpected monetization contract: %+v", contract)
	}

	landing := httptest.NewRecorder()
	h.ServeHTTP(landing, httptest.NewRequest(http.MethodGet, s.absolute("/?lang=zh-CN"), nil))
	body := landing.Body.String()
	for _, expected := range []string{"data-locale=\"zh-CN\"", "data-i18n", "data-adsense-client=\"ca-pub-test\""} {
		if !strings.Contains(body, expected) {
			t.Fatalf("landing page is missing %q: %s", expected, body)
		}
	}
	if strings.Contains(body, "data-admob-app-id") || strings.Contains(body, "Open reward app") {
		t.Fatalf("landing page unexpectedly exposes parked AdMob reward UI: %s", body)
	}
	js := expandedAppJS
	for _, expected := range []string{"cwc-adblock-gate", "AdSense script unavailable", "Enhanced Tracking Protection", "data-ad-status", "/api/monetization/config"} {
		if !strings.Contains(js, expected) {
			t.Fatalf("app JS is missing AdSense recovery behavior %q", expected)
		}
	}
	if strings.Contains(body, "<style") || !strings.Contains(body, "/assets/app.css") || !strings.Contains(body, "/assets/app.js") {
		t.Fatalf("landing page did not use the shared local UI assets")
	}
	csp := landing.Header().Get("Content-Security-Policy")
	if strings.Contains(csp, "script-src 'unsafe-inline'") || strings.Contains(csp, "style-src 'unsafe-inline'") {
		t.Fatalf("UI CSP unexpectedly permits inline code: %s", csp)
	}
	if !strings.Contains(csp, "style-src-attr 'unsafe-inline'") || !strings.Contains(csp, "style-src 'self' 'nonce-") {
		t.Fatalf("UI CSP is missing the scoped Material Web style policy: %s", csp)
	}
	for _, path := range []string{"/docs?lang=zh-CN", "/connect?lang=zh-CN", "/account?lang=zh-CN", "/admin?lang=zh-CN"} {
		page := httptest.NewRecorder()
		h.ServeHTTP(page, httptest.NewRequest(http.MethodGet, s.absolute(path), nil))
		pageBody := page.Body.String()
		if page.Code != http.StatusOK || !strings.Contains(pageBody, `data-locale="zh-CN"`) || !strings.Contains(pageBody, "/assets/app.css") || !strings.Contains(pageBody, "/assets/app.js") || strings.Contains(pageBody, "<style") {
			t.Fatalf("page %s did not use the shared localized UI shell: status=%d body=%s", path, page.Code, pageBody)
		}
	}
}

func TestOAuthAuthorizationPageKeepsNativeFormSemanticsAndConstrainedLayout(t *testing.T) {
	s, err := New(Config{
		PublicURL: "http://127.0.0.1:19302",
		StateDir:  t.TempDir(),
		Mode:      ModePrivate,
		Password:  "oauth-ui-password-12345",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, s.absolute("/oauth/authorize"), nil)
	s.renderAuthorizationWithCSRFRequest(rr, req, "request", Client{ID: "client", Name: "ChatGPT", RedirectURIs: []string{"https://chatgpt.com/connector_platform_oauth_redirect"}}, s.absolute("/mcp"), "mcp offline_access", "https://chatgpt.com/connector_platform_oauth_redirect", "csrf", User{}, false)
	body := rr.Body.String()
	for _, expected := range []string{`class="oauth-shell"`, `class="oauth-card"`, `class="oauth-form"`, `name="decision" value="login"`, `/assets/app.css?v=` + appCSSAssetVersion} {
		if !strings.Contains(body, expected) {
			t.Fatalf("OAuth page is missing %q: %s", expected, body)
		}
	}
	for _, forbidden := range []string{"/assets/app.js", "/assets/material-web.js", "md-filled-button", "md-text-button"} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("OAuth page loaded form-mutating UI code %q: %s", forbidden, body)
		}
	}
	if !strings.Contains(appCSS, `.oauth-shell { width: min(760px, 100%); margin: 0 auto; }`) || !strings.Contains(appCSS, `.oauth-card {`) {
		t.Fatal("OAuth CSS lost its centered constrained card layout")
	}
}

func TestSharedUIJavaScriptDoesNotMutateNativeFormControls(t *testing.T) {
	for _, expected := range []string{
		`if (source.closest("form")) return;`,
		`const submit = event.submitter;`,
		`event.preventDefault();`,
	} {
		if !strings.Contains(appJS, expected) {
			t.Fatalf("shared UI JavaScript is missing form-safety guard %q", expected)
		}
	}
	if strings.Contains(appJS, `submit.disabled = true`) {
		t.Fatal("shared UI JavaScript disables the successful submitter before form data is constructed")
	}
}

func TestUIAssetsRevalidateAcrossDeployments(t *testing.T) {
	s, err := New(Config{PublicURL: "http://127.0.0.1:19303", StateDir: t.TempDir(), Password: "asset-cache-password-12345"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	first := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/assets/app.css?v="+appCSSAssetVersion, nil)
	s.handleUIAsset(first, req)
	if first.Code != http.StatusOK || first.Header().Get("Cache-Control") != "public, no-cache" {
		t.Fatalf("asset cache policy status=%d cache=%q", first.Code, first.Header().Get("Cache-Control"))
	}
	etag := first.Header().Get("ETag")
	if etag == "" {
		t.Fatal("UI asset response omitted ETag")
	}
	second := httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/assets/app.css?v="+appCSSAssetVersion, nil)
	req.Header.Set("If-None-Match", etag)
	s.handleUIAsset(second, req)
	if second.Code != http.StatusNotModified || second.Body.Len() != 0 {
		t.Fatalf("conditional asset status=%d body=%q", second.Code, second.Body.String())
	}
}

func TestUIAssetURLsAreContentAddressed(t *testing.T) {
	html := versionUIAssetURLs(`<link rel="stylesheet" href="/assets/app.css?v=content"><script src="/assets/app.js?v=content"></script>`)
	if !strings.Contains(html, "/assets/app.css?v="+appCSSAssetVersion) || !strings.Contains(html, "/assets/app.js?v="+appJSAssetVersion) {
		t.Fatalf("content-addressed UI asset URLs missing: %s", html)
	}
	if strings.Contains(html, "?v=content") {
		t.Fatalf("UI asset placeholder leaked to rendered HTML: %s", html)
	}
	if !strings.Contains(expandedAppJS, "/assets/material-web.js?v="+materialWebAssetVersion) || strings.Contains(expandedAppJS, "material-web.js?v=content") {
		t.Fatal("Material Web dependency is not content-addressed")
	}
}

func TestOAuthConsentCSPAllowsOnlyRequestedRegisteredCallback(t *testing.T) {
	s, err := New(Config{PublicURL: "http://127.0.0.1:19302", StateDir: t.TempDir(), Mode: ModePrivate, Password: "oauth-ui-password-12345"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, tc := range []struct{ redirect, registered, want string }{
		{"http://127.0.0.1:49200/callback", "http://127.0.0.1:49200/callback", "http://127.0.0.1:49200"},
		{"https://chatgpt.com/callback?test=1", "https://chatgpt.com/callback?test=1", "https://chatgpt.com"},
		{"https://evil.example/callback", "https://client.example/callback", ""},
		{"https://*.example/callback", "https://*.example/callback", ""},
		{"https://evil.example;script-src/callback", "https://evil.example;script-src/callback", ""},
	} {
		t.Run(tc.redirect, func(t *testing.T) {
			rr := httptest.NewRecorder()
			handler := SecurityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				s.renderAuthorizationWithCSRFRequest(w, r, "request", Client{ID: "client", RedirectURIs: []string{tc.registered, "https://other.example/callback"}}, s.absolute("/mcp"), "mcp offline_access", tc.redirect, "csrf", User{}, false)
			}))
			handler.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, s.absolute("/oauth/authorize"), nil))
			policy := rr.Header().Get("Content-Security-Policy")
			expected := "form-action 'self'"
			if tc.want != "" {
				expected += " " + tc.want
			}
			if !strings.Contains(policy, expected+";") || strings.Contains(policy, "other.example") || !strings.Contains(policy, "frame-ancestors 'none'") {
				t.Fatalf("unexpected consent policy: %s", policy)
			}
		})
	}
	rr := httptest.NewRecorder()
	SecurityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})).ServeHTTP(rr, httptest.NewRequest(http.MethodGet, s.absolute("/"), nil))
	if !strings.Contains(rr.Header().Get("Content-Security-Policy"), "form-action 'self';") {
		t.Fatal("ordinary pages lost the same-origin form policy")
	}
}
