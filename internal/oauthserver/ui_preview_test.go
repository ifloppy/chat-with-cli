//go:build ui_preview

package oauthserver

// This opt-in exporter exercises the production templates with deterministic,
// invented data. It never creates a Server, opens Relay state, or authenticates.

import (
	"fmt"
	"html/template"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/protocol"
)

func TestRenderUIPreview(t *testing.T) {
	out := os.Getenv("CWC_UI_PREVIEW_DIR")
	if out == "" {
		t.Skip("set CWC_UI_PREVIEW_DIR to export static UI fixtures")
	}
	if !filepath.IsAbs(out) {
		t.Fatal("CWC_UI_PREVIEW_DIR must be an absolute path")
	}
	write := func(name string, data []byte) {
		t.Helper()
		path := filepath.Join(out, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	write("assets/app.css", []byte(appCSS))
	write("assets/app.js", []byte(expandedAppJS))
	write("assets/material-web.js", materialWebJS)

	render := func(name, route string, tmpl *template.Template, data any, shell string) {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+route, nil)
		var err error
		switch shell {
		case "ui":
			err = executeUITemplate(rec, req, tmpl, data)
		case "security":
			err = executeSecurityTemplate(rec, req, tmpl, data)
		default:
			err = executeTemplateWithUINonce(rec, req, tmpl, data)
		}
		if err != nil {
			t.Fatalf("render %s: %v", name, err)
		}
		write(name+".html", rec.Body.Bytes())
	}

	const base = "https://relay.example.test"
	const github = "https://github.com/ifloppy/chat-with-cli"
	now := time.Date(2026, 12, 6, 12, 30, 0, 0, time.UTC)
	const gib = int64(1 << 30)
	full := protocol.AgentCapabilities{FilesystemRead: true, FilesystemWrite: true, Exec: true, ScreenRead: true, AccessibilityRead: true, ComputerInput: true, MaxActiveTasks: 32}
	readonly := protocol.AgentCapabilities{FilesystemRead: true, ScreenRead: true, AccessibilityRead: true}
	devices := []accountDeviceView{
		{Selector: "d/1", Alias: "design-laptop", Route: "id/11111111111111111111111111111111", ID: "11111111111111111111111111111111", Name: "设计笔电 · Linux", Online: true, LastSeen: now, Capabilities: full, ProofBound: true, MCPURL: base + "/mcp/id/11111111111111111111111111111111"},
		{Selector: "d/2", Alias: "studio-pc", Route: "id/22222222222222222222222222222222", ID: "22222222222222222222222222222222", Name: "Studio Workstation / Windows 11 / 项目协作与视频工作站", Online: true, LastSeen: now.Add(-time.Minute), Capabilities: full, ProofBound: true, MCPURL: base + "/mcp/id/22222222222222222222222222222222", DeviceControlView: DeviceControlView{Exclusive: true, Controller: "demo-collaborator", ControlExpires: now.Add(5 * time.Minute)}},
		{Selector: "d/3", Alias: "android", Route: "id/33333333333333333333333333333333", ID: "33333333333333333333333333333333", Name: "Android · 随身设备", LastSeen: now.Add(-3 * time.Hour), Capabilities: readonly, ProofBound: true, MCPURL: base + "/mcp/id/33333333333333333333333333333333"},
	}
	shares := []accountShareView{
		{ID: "preview-share-outgoing", Route: devices[1].Route, Device: devices[1].Name, Owner: "demo-owner", Recipient: "demo-collaborator", Pending: true, DurationHours: 24, InviteExpires: now.Add(7 * 24 * time.Hour), Permissions: []string{"File read", "Screen and UI read"}},
		{ID: "preview-share-incoming", Route: "id/44444444444444444444444444444444", Device: "协作资料库 · Read only", Owner: "demo-team", Recipient: "demo-owner", Incoming: true, Enabled: true, DurationHours: 72, ExpiresAt: now.Add(72 * time.Hour), Selector: "d/4", Alias: "team-library", MCPURL: base + "/mcp/id/44444444444444444444444444444444", Permissions: []string{"File read", "Screen and UI read"}},
	}
	account := accountPageData{
		Username: "demo-owner", Admin: true, PublicURL: base, PublicInstance: true, WorkbenchEnabled: true,
		UsageMeteringEnabled: true, UsageQuotaBytes: 20 * gib, UsageUsedBytes: 5 * gib, UsageRemainingBytes: 15 * gib,
		Devices: devices, Shares: shares, CSRFToken: "preview-only-not-a-real-token",
		Sessions: []accountSessionView{
			{Handle: "preview-current-session", Label: "Firefox · Linux", Current: true, Created: now.Add(-48 * time.Hour), LastSeen: now, Expires: now.Add(28 * 24 * time.Hour)},
			{Handle: "preview-mobile-session", Label: "Chrome · Android", Created: now.Add(-24 * time.Hour), LastSeen: now.Add(-2 * time.Hour), Expires: now.Add(29 * 24 * time.Hour)},
		},
		Grants: []accountGrantView{
			{FamilyHandle: "preview-chatgpt", Label: "preview-chatgpt", ClientName: "ChatGPT", Resource: base + "/mcp", Expires: now.Add(29 * 24 * time.Hour)},
			{FamilyHandle: "preview-desktop", Label: "preview-desktop", ClientName: "Desktop MCP client", Resource: base + "/mcp/id/11111111111111111111111111111111", Expires: now.Add(14 * 24 * time.Hour)},
		},
	}
	render("home", "/?lang=zh-CN", landingTemplate, landingPageData{Version: "local-preview", Mode: ModePublic, Admin: true, GitHubURL: github, PublicURL: base, Locale: "zh-CN"}, "")
	render("account", "/account?lang=zh-CN", accountTemplate, account, "ui")
	emptyAccount := account
	emptyAccount.WorkbenchEnabled = false
	emptyAccount.Devices, emptyAccount.Shares, emptyAccount.Sessions, emptyAccount.Grants = nil, nil, nil, nil
	emptyAccount.UsageUsedBytes, emptyAccount.UsageRemainingBytes = 0, emptyAccount.UsageQuotaBytes
	render("account-empty", "/account?lang=zh-CN", accountTemplate, emptyAccount, "ui")
	render("login", "/account/login?lang=zh-CN", accountLoginTemplate, account, "ui")

	admin := adminPageData{
		Version: "local-preview", Mode: ModePublic, PublicURL: base, Username: "demo-owner", CSRFToken: account.CSRFToken,
		RegistrationPolicy: "invite", DCREnabled: true, MCPEnabled: true, AgentEnabled: true, Uptime: "3d 4h",
		OnlineAgents: 2, RegisteredDevices: 3, RetiredDevices: 1, Users: 4, OAuthClients: 2, ApprovedClients: 2, Sessions: 2, TokenCount: 6,
		UsageMeteringEnabled: true, UsageDefaultQuotaBytes: 20 * gib, PageSize: 25, Sort: "name", Shares: shares,
		UserList: []adminUserView{
			{ID: "preview-owner", Username: "demo-owner", Admin: true, CreatedAt: now.Add(-30 * 24 * time.Hour), LastLoginAt: now, Devices: 3},
			{ID: "preview-collaborator", Username: "demo-collaborator", CreatedAt: now.Add(-7 * 24 * time.Hour), LastLoginAt: now.Add(-time.Hour), Devices: 0},
			{ID: "preview-team", Username: "demo-team", CreatedAt: now.Add(-12 * 24 * time.Hour), LastLoginAt: now.Add(-2 * time.Hour), Devices: 1},
			{ID: "preview-disabled", Username: "demo-inactive", Disabled: true, CreatedAt: now.Add(-20 * 24 * time.Hour), Devices: 0},
		},
		Clients:         []Client{{ID: "preview-client-chatgpt", Name: "ChatGPT", RedirectURIs: []string{"https://app.example.test/oauth/callback"}, Approved: true}},
		Tokens:          []adminTokenView{{Handle: "preview-token-metadata", Label: "ChatGPT", Kind: "access", ClientID: "preview-client-chatgpt", Username: "demo-owner", Resource: base + "/mcp", Expires: now.Add(time.Hour)}},
		SessionList:     []adminSessionView{{Handle: "preview-current-session", Label: "Firefox · Linux", Username: "demo-owner", Created: now.Add(-48 * time.Hour), LastSeen: now, Expires: now.Add(28 * 24 * time.Hour)}},
		UsageUsers:      []adminUsageView{{ID: "preview-owner", Username: "demo-owner", Quota: 20 * gib, Used: 5 * gib, Remaining: 15 * gib}, {ID: "preview-team", Username: "demo-team", Quota: 10 * gib, Used: 2 * gib, Remaining: 8 * gib}},
		Invites:         []adminInviteView{{Handle: "preview-invite", Label: "一次性邀请 · 示例", Expires: now.Add(24 * time.Hour), UsesRemaining: 1, CreatedBy: "demo-owner"}},
		ActivationCodes: []adminActivationCodeView{{Label: "preview-code-label", Quota: 10 * gib, Expires: now.Add(7 * 24 * time.Hour), UsesRemaining: 1, CreatedBy: "demo-owner"}},
		Events:          []SecurityEvent{{Time: now, Event: "device.connected", User: "demo-owner", Device: devices[0].Name, RemoteIP: "192.0.2.10", Success: true}, {Time: now.Add(-time.Minute), Event: "session.login", User: "demo-owner", RemoteIP: "192.0.2.10", Success: true}},
	}
	for i, d := range devices {
		view := adminDeviceView{DeviceControlView: d.DeviceControlView, Route: d.Route, ID: d.ID, Name: d.Name, Owner: account.Username, Online: d.Online, LastSeen: d.LastSeen, ConnectedAt: now.Add(-time.Duration(i+1) * time.Hour), ProofBound: d.ProofBound, Capabilities: d.Capabilities}
		if i == 1 {
			view.PendingUsers = []string{"demo-collaborator"}
		}
		admin.Devices = append(admin.Devices, view)
	}
	for _, section := range []string{"overview", "devices", "users", "shares", "sessions", "clients", "tokens", "quotas", "invites", "codes", "events"} {
		admin.Section = section
		admin.ReturnURL = "/admin?section=" + section
		count := map[string]int{"overview": 3, "devices": 3, "users": 4, "shares": 2, "sessions": 1, "clients": 1, "tokens": 1, "quotas": 2, "invites": 1, "codes": 1, "events": 2}[section]
		admin.Pager = adminPager{Page: 1, Pages: 1, Total: count, From: 1, To: count}
		render("admin-"+section, admin.ReturnURL+"&lang=zh-CN", adminTemplate, admin, "ui")
	}
	render("connect", "/connect?lang=zh-CN", connectTemplateV2, map[string]any{
		"Public": true, "Admin": true, "PublicURL": base, "GitHub": github, "Locale": "zh-CN", "WindowsPackage": true,
		"WindowsCommand": windowsInstallCommand(base), "ShellRelay": quoteShell(base),
		"ShellInstallURL": quoteShell(base + "/install.sh"), "PowerShellRelay": quotePowerShell(base),
	}, "")
	render("docs", "/docs?lang=zh-CN", docsTemplateV2, map[string]any{"Base": github, "Admin": true, "Locale": "zh-CN"}, "")
	render("oauth", "/oauth/authorize?lang=zh-CN", authorizationTemplate, map[string]any{
		"RequestID": "preview-request", "Client": "ChatGPT", "ClientID": "preview-client-chatgpt", "Callback": "https://app.example.test",
		"Resource": base + "/mcp", "Scope": "mcp offline_access", "CSRFToken": account.CSRFToken, "LoggedIn": true,
		"Username": account.Username, "PublicInstance": true, "UnverifiedClient": true,
	}, "security")
	write("preview-manifest.txt", []byte("Static CWC UI fixtures. All users, device IDs, dates, usage, and tokens are invented.\nGenerated from current local templates and assets.\n"))
	fmt.Println("UI fixtures exported to", out)
}
