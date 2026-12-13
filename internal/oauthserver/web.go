package oauthserver

import (
	"context"
	"crypto/subtle"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const setupCSRFCookie = "cwc_setup_csrf"

type uiCSPNonceContextKey struct{}

func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nonce := randomToken(24)
		r = r.WithContext(context.WithValue(r.Context(), uiCSPNonceContextKey{}, nonce))
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		// The UI assets are local and only the optional, explicitly configured
		// AdSense loader is allowed to come from Google. Keeping scripts out of
		// the HTML lets the Relay retain a strict CSP without sacrificing the
		// theme, language, copy, and progressive-enhancement interactions. The
		// narrowly scoped style-src-attr exception is required by Material Web's
		// menu positioning; script-src remains free of unsafe-inline.
		w.Header().Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; style-src 'self' 'nonce-"+nonce+"'; style-src-attr 'unsafe-inline'; script-src 'self' https://pagead2.googlesyndication.com; connect-src 'self' https://pagead2.googlesyndication.com https://googleads.g.doubleclick.net; frame-src https://googleads.g.doubleclick.net; img-src 'self' data: https://pagead2.googlesyndication.com https://googleads.g.doubleclick.net; font-src 'self'")
		next.ServeHTTP(w, r)
	})
}

// Only literal HTTP(S) origins may enter a CSP source list. In particular,
// do not let an OAuth client register a wildcard or inject CSP delimiters.
func allowOAuthFormRedirect(w http.ResponseWriter, client Client, redirectURI string) {
	if !exactRedirect(client, redirectURI) || !validRedirectURI(redirectURI) {
		return
	}
	u, err := url.Parse(redirectURI)
	if err != nil {
		return
	}
	host := u.Hostname()
	if net.ParseIP(host) == nil {
		for _, c := range host {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-') {
				return
			}
		}
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return
		}
	}
	origin := strings.ToLower(u.Scheme) + "://" + u.Host
	policy := w.Header().Get("Content-Security-Policy")
	const directive = "form-action 'self';"
	if strings.Contains(policy, directive) {
		w.Header().Set("Content-Security-Policy", strings.Replace(policy, directive, "form-action 'self' "+origin+";", 1))
	}
}

type landingPageData struct {
	Version         string
	Mode            string
	Admin           bool
	GitHubURL       string
	PublicURL       string
	SetupAvailable  bool
	Degraded        bool
	Locale          string
	AdSenseClientID string
	AdSenseSlot     string
}

var landingTemplate = template.Must(template.New("landing").Parse(`<!doctype html>
<html lang="en" data-locale="{{.Locale}}" data-admin="{{.Admin}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="description" content="A secure, open-source bridge between AI tools and your workstation."><title data-i18n="Chat with CLI · Connect with confidence">Chat with CLI · Connect with confidence</title><link rel="stylesheet" href="/assets/app.css?v=content"><script src="/assets/app.js?v=content" defer></script></head>
<body><div class="page">
<header class="topbar"><a class="brand" href="/"><span class="brand-mark" aria-hidden="true">⌁</span><span class="brand-name">Chat with CLI</span></a><nav class="nav" aria-label="Primary navigation" data-i18n-aria-label="Primary navigation"><a href="/docs" data-i18n="Docs">Docs</a><a href="{{.GitHubURL}}" rel="noreferrer" data-i18n="GitHub">GitHub</a><div class="ui-controls" data-ui-controls></div></nav></header>
<main>
<section class="hero"><div class="hero-grid"><div class="hero-copy"><span class="eyebrow" data-i18n="{{.Mode}} relay">{{.Mode}} relay</span><h1><span data-i18n="Install once. Connect everywhere.">Install once. Connect everywhere.</span></h1><p class="lead" data-i18n="A calm, secure bridge between your AI tools and the workstation where work gets done.">A calm, secure bridge between your AI tools and the workstation where work gets done.</p>
<div class="actions">{{if .SetupAvailable}}<a class="button primary" href="/setup" data-i18n="Finish first-run setup">Finish first-run setup</a>{{else}}<a class="button primary" href="/connect" data-i18n="Add a workstation">Add a workstation</a><a class="button tonal" href="/account" data-i18n="Manage my account">Manage my account</a>{{end}}</div>
</div><div class="hero-visual" role="img" aria-label="MCP client connected through an outbound Relay to an Agent" data-i18n-aria-label="MCP client connected through an outbound Relay to an Agent">
<div class="visual-heading"><strong data-i18n="Your AI, connected.">Your AI, connected.</strong><span>MCP</span></div>
<svg class="connection-diagram" viewBox="0 24 480 114" width="480" height="114" aria-hidden="true">
<path class="diagram-line" d="M114 85H204M276 85H366"/><path class="diagram-line" d="m197 81 7 4-7 4m86-8-7 4 7 4"/>
<rect class="diagram-node" x="42" y="49" width="72" height="72" rx="20"/><rect class="diagram-node diagram-relay" x="204" y="49" width="72" height="72" rx="20"/><rect class="diagram-node" x="366" y="49" width="72" height="72" rx="20"/>
<g class="diagram-icon" transform="translate(62 69)"><path d="M7 3h18a4 4 0 0 1 4 4v13a4 4 0 0 1-4 4H12l-8 5V7a4 4 0 0 1 3-4Z"/><path d="M10 11h13M10 17h8"/></g>
<g class="diagram-icon relay-icon" transform="translate(224 69)"><rect x="3" y="3" width="26" height="11" rx="3"/><rect x="3" y="18" width="26" height="11" rx="3"/><path d="M9 8.5h.1M9 23.5h.1M16 8.5h7M16 23.5h7"/></g>
<g class="diagram-icon" transform="translate(386 69)"><rect x="2" y="3" width="28" height="20" rx="3"/><path d="M16 23v6M9 29h14M8 10l4 4-4 4M16 18h7"/></g>
</svg>
<div class="diagram-labels" aria-hidden="true"><div><strong data-i18n="AI client">AI client</strong><span>ChatGPT · Claude</span></div><div><strong>CWC Relay</strong><span>OAuth · MCP</span></div><div><strong data-i18n="Your device">Your device</strong><span>Agent</span></div></div>
<div class="visual-tools" aria-hidden="true"><span class="tool-chip"><svg viewBox="0 0 24 24"><path d="M3 7h6l2 2h10v10H3Z"/><path d="M3 7V5h6l2 2"/></svg><span data-i18n="File tools">File tools</span></span><span class="tool-chip"><svg viewBox="0 0 24 24"><path d="m4 6 6 6-6 6m10 0h6"/></svg><span data-i18n="Task tools">Task tools</span></span><span class="tool-chip"><svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="13" rx="2"/><path d="M12 17v4M8 21h8"/></svg><span data-i18n="Screen tools">Screen tools</span></span></div>
<span class="visual-caption" data-i18n="outbound · scoped · observable">outbound · scoped · observable</span></div></div>
<div class="hero-notice">{{if eq .Mode "public"}}<div class="trust-card"><strong data-i18n="Do not trust a public Relay with sensitive access">Do not trust a public Relay with sensitive access</strong><span data-i18n="A public Relay isolates normal users from each other, but the operator controls the server code and can observe or alter MCP traffic. This includes instances run by the software author. Self-host a private Relay when confidentiality or high-trust computer access matters.">A public Relay isolates normal users from each other, but the operator controls the server code and can observe or alter MCP traffic. This includes instances run by the software author. Self-host a private Relay when confidentiality or high-trust computer access matters.</span></div>{{end}}</div></section>
<section class="section"><div class="section-heading"><div><span class="eyebrow" data-i18n="Features">Features</span><h2 data-i18n="Everything you need to work with confidence.">Everything you need to work with confidence.</h2></div><p data-i18n="A small surface area, thoughtful defaults, and clear control over every capability.">A small surface area, thoughtful defaults, and clear control over every capability.</p></div><div class="feature-grid"><article class="feature-card"><div class="feature-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="m7 7-5 5 5 5m10-10 5 5-5 5m-7 3 4-16"/></svg></div><h3 data-i18n="MCP-native workflow">MCP-native workflow</h3><p data-i18n="Connect ChatGPT and other MCP clients to bounded filesystem, task, and optional Computer Use tools.">Connect ChatGPT and other MCP clients to bounded filesystem, task, and optional Computer Use tools.</p></article><article class="feature-card"><div class="feature-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M4 12h16m-6-6 6 6-6 6M4 5v14"/></svg></div><h3 data-i18n="Outbound by default">Outbound by default</h3><p data-i18n="The workstation Agent connects outward and reconnects automatically. The Relay never initiates a workstation connection.">The workstation Agent connects outward and reconnects automatically. The Relay never initiates a workstation connection.</p></article><article class="feature-card"><div class="feature-icon" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="m12 3 8 3v6c0 5-8 9-8 9s-8-4-8-9V6Z"/><path d="m8 12 3 3 5-6"/></svg></div><h3 data-i18n="Guardrails you can see">Guardrails you can see</h3><p data-i18n="Read-only profiles, device-bound OAuth, local approvals, audit metadata, and an emergency kill switch keep authority legible.">Read-only profiles, device-bound OAuth, local approvals, audit metadata, and an emergency kill switch keep authority legible.</p></article></div></section>
<section class="section"><div class="stats"><div class="stat"><strong>MCP</strong><span data-i18n="Tools labeled by capability">Tools labeled by capability</span></div><div class="stat"><strong>0</strong><span data-i18n="public ports required on your device">public ports required on your device</span></div><div class="stat"><strong>1</strong><span data-i18n="small binary to install">small binary to install</span></div></div></section>
<section class="section"><div class="section-heading"><div><span class="eyebrow" data-i18n="Relay">Relay</span><h2 data-i18n="A connection you can understand.">A connection you can understand.</h2></div><p data-i18n="See the instance mode, software version, and authorization health before you connect anything.">See the instance mode, software version, and authorization health before you connect anything.</p></div><div class="grid"><div class="card"><h3 data-i18n="Relay">Relay</h3><div class="meta"><span data-i18n="Version">Version</span><b>{{.Version}}</b><span data-i18n="Instance">Instance</span><b data-i18n="{{.Mode}}">{{.Mode}}</b><span data-i18n="Status">Status</span>{{if .Degraded}}<b class="status bad" data-i18n="authorization frozen">authorization frozen</b>{{else}}<b class="status ok" data-i18n="ready">ready</b>{{end}}</div></div><div class="card"><h3>{{if .SetupAvailable}}<span data-i18n="Setup required">Setup required</span>{{else}}<span data-i18n="Relay configured">Relay configured</span>{{end}}</h3>{{if .SetupAvailable}}<p data-i18n="The Relay has not created its owner account yet. Use the one-time token stored locally on the Relay host.">The Relay has not created its owner account yet. Use the one-time token stored locally on the Relay host.</p>{{else}}<p data-i18n="Owner setup is complete. Devices and credentials are visible only after administrator sign-in.">Owner setup is complete. Devices and credentials are visible only after administrator sign-in.</p>{{end}}</div><div class="card"><h3 data-i18n="Private by design">Private by design</h3><p data-i18n="OAuth credentials are bound to one user, exact device resource, and scope. New public devices use cryptographic immutable IDs.">OAuth credentials are bound to one user, exact device resource, and scope. New public devices use cryptographic immutable IDs.</p></div></div></section>
{{if .AdSenseClientID}}{{if .AdSenseSlot}}<section class="ad-slot ad-slot-top" data-ad-placement="top" data-adsense-client="{{.AdSenseClientID}}" aria-label="Advertisement" data-i18n-aria-label="Advertisement"><div class="ad-label" data-i18n="Advertisement">Advertisement</div><ins class="adsbygoogle adsense-unit" data-ad-client="{{.AdSenseClientID}}" data-ad-slot="{{.AdSenseSlot}}" data-ad-format="auto" data-full-width-responsive="true"></ins></section>{{end}}{{end}}
{{if .AdSenseClientID}}{{if .AdSenseSlot}}<section class="ad-slot ad-slot-inline" data-ad-placement="inline" data-adsense-client="{{.AdSenseClientID}}" aria-label="Advertisement" data-i18n-aria-label="Advertisement"><div class="ad-label" data-i18n="Advertisement">Advertisement</div><ins class="adsbygoogle adsense-unit" data-ad-client="{{.AdSenseClientID}}" data-ad-slot="{{.AdSenseSlot}}" data-ad-format="auto" data-full-width-responsive="true"></ins></section>{{end}}{{end}}

{{if .AdSenseClientID}}{{if .AdSenseSlot}}<section class="ad-slot ad-slot-bottom" data-ad-placement="bottom" data-adsense-client="{{.AdSenseClientID}}" aria-label="Advertisement" data-i18n-aria-label="Advertisement"><div class="ad-label" data-i18n="Advertisement">Advertisement</div><ins class="adsbygoogle adsense-unit" data-ad-client="{{.AdSenseClientID}}" data-ad-slot="{{.AdSenseSlot}}" data-ad-format="auto" data-full-width-responsive="true"></ins></section>{{end}}{{end}}
{{if not .SetupAvailable}}<section class="section"><div class="section-heading"><div><span class="eyebrow">MCP</span><h2 data-i18n="Account MCP server URL">Account MCP server URL</h2></div><a class="connect-skip" href="/connect#connect-client" data-i18n="Agent online? Connect your AI client">Agent online? Connect your AI client</a></div>
<div class="copy-row"><code class="command" id="mcp-endpoint">{{.PublicURL}}/mcp</code><button class="copy-button" type="button" data-copy-target="mcp-endpoint" data-i18n="Copy">Copy</button></div></section>{{end}}
</main><footer class="footer"><span><span data-i18n="Health endpoint">Health endpoint</span>: <code>/health</code>. <span data-i18n="No device inventory or host information is exposed on this public page.">No device inventory or host information is exposed on this public page.</span></span><span><a href="/docs" data-i18n="Documentation">Documentation</a> · <a href="{{.GitHubURL}}" rel="noreferrer" data-i18n="Open source">Open source</a></span></footer>
</div></body></html>`))

// All public pages use the shared local asset bundle. Keeping the templates
// together makes the single-binary deployment easy to audit and version.
var docsTemplateV2 = template.Must(template.New("docs-v2").Parse(`<!doctype html>
<html lang="en" data-locale="{{.Locale}}" data-admin="{{.Admin}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="description" content="Chat with CLI guides and operational documentation."><title data-i18n="Documentation · Chat with CLI">Documentation · Chat with CLI</title><link rel="stylesheet" href="/assets/app.css?v=content"><script src="/assets/app.js?v=content" defer></script></head>
<body><div class="page narrow"><header class="topbar"><a class="brand" href="/"><span class="brand-mark" aria-hidden="true">⌁</span><span class="brand-name">Chat with CLI</span></a><nav class="nav"><div class="ui-controls" data-ui-controls></div></nav></header><main><div class="page-header"><span class="eyebrow" data-i18n="Documentation">Documentation</span><h1 data-i18n="Chat with CLI documentation">Chat with CLI documentation</h1><p data-i18n="Start here when you are deploying a Relay, pairing a workstation, or connecting an MCP client.">Start here when you are deploying a Relay, pairing a workstation, or connecting an MCP client.</p></div><div class="card"><p class="muted" data-i18n="The binary ships with this navigation page. The complete, versioned operator documentation is maintained in the open-source project.">The binary ships with this navigation page. The complete, versioned operator documentation is maintained in the open-source project.</p><p><a href="{{.Base}}/blob/main/docs/README.zh-CN.md" data-i18n="中文">中文</a> · <a href="{{.Base}}/blob/main/docs/README.md" data-i18n="English guide">English guide</a></p></div><div class="grid"><div class="card"><h3 data-i18n="Start and connect">Start and connect</h3><p><a href="{{.Base}}/blob/main/docs/quick-start.md" data-i18n="Quick start">Quick start</a></p><p><a href="{{.Base}}/blob/main/docs/install.md" data-i18n="Install">Install</a> · <a href="{{.Base}}/blob/main/docs/agent.md" data-i18n="Agent configuration">Agent configuration</a></p><p><a href="{{.Base}}/blob/main/docs/chatgpt.md" data-i18n="ChatGPT / MCP">ChatGPT / MCP</a> · <a href="{{.Base}}/blob/main/docs/self-host-with-chatgpt.md" data-i18n="Self-host with ChatGPT">Self-host with ChatGPT</a></p></div><div class="card"><h3 data-i18n="Operate a Relay">Operate a Relay</h3><p><a href="{{.Base}}/blob/main/docs/private-instance.md" data-i18n="Private Relay">Private Relay</a> · <a href="{{.Base}}/blob/main/docs/public-instance.md" data-i18n="Public Relay">Public Relay</a></p><p><a href="{{.Base}}/blob/main/docs/deployment.md" data-i18n="Deployment">Deployment</a> · <a href="{{.Base}}/blob/main/docs/reverse-proxy.md" data-i18n="Reverse proxy">Reverse proxy</a></p><p><a href="{{.Base}}/blob/main/docs/admin.md" data-i18n="Administration">Administration</a> · <a href="{{.Base}}/blob/main/docs/backup-restore.md" data-i18n="Backup and restore">Backup and restore</a></p></div><div class="card"><h3 data-i18n="Safety and maintenance">Safety and maintenance</h3><p><a href="{{.Base}}/blob/main/docs/security.md" data-i18n="Security">Security</a> · <a href="{{.Base}}/blob/main/docs/threat-model.md" data-i18n="Threat model">Threat model</a></p><p><a href="{{.Base}}/blob/main/docs/computer-use.md" data-i18n="Computer Use">Computer Use</a> · <a href="{{.Base}}/blob/main/docs/cloudflare.md" data-i18n="Cloudflare">Cloudflare</a></p><p><a href="{{.Base}}/blob/main/docs/upgrade.md" data-i18n="Upgrade and rollback">Upgrade and rollback</a> · <a href="{{.Base}}/blob/main/docs/troubleshooting.md" data-i18n="Troubleshooting">Troubleshooting</a></p></div></div><div class="support-card"><div><h3 data-i18n="Need a quick path?">Need a quick path?</h3><p><span data-i18n="Use the interactive terminal hub after installation:">Use the interactive terminal hub after installation:</span> <code>cwc</code>.</p><p class="muted" data-i18n="Older installations can still use the chat-with-cli command.">Older installations can still use the chat-with-cli command.</p></div><a class="button primary" href="/connect" data-i18n="Connect a workstation">Connect a workstation</a></div></main><footer class="footer"><span data-i18n="Docs are maintained alongside each version of the source.">Docs are maintained alongside each version of the source.</span><span><a href="/" data-i18n="Back to home">Back to home</a> · <a href="{{.Base}}" rel="noreferrer" data-i18n="Open source">Open source</a></span></footer></div></body></html>`))

var connectTemplateV2 = template.Must(template.New("connect-v2").Parse(`<!doctype html>
<html lang="en" data-locale="{{.Locale}}" data-admin="{{.Admin}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title data-i18n="Connect a computer · Chat with CLI">Connect a computer · Chat with CLI</title><link rel="stylesheet" href="/assets/app.css?v=content"><script src="/assets/app.js?v=content" defer></script></head>
<body><div class="page narrow"><header class="topbar"><a class="brand" href="/"><span class="brand-mark" aria-hidden="true">⌁</span><span class="brand-name">Chat with CLI</span></a><nav class="nav"><a href="/docs" data-i18n="Docs">Docs</a><div class="ui-controls" data-ui-controls></div></nav></header><main><div class="page-header connect-header"><div><h1 data-i18n="Connect a computer">Connect a computer</h1><p data-i18n="Install the Agent on the device you want to control, then connect your AI client.">Install the Agent on the device you want to control, then connect your AI client.</p></div><a class="connect-skip" href="#connect-client" data-i18n="Agent online? Connect your AI client">Agent online? Connect your AI client</a></div>
{{if .Public}}<div class="warning"><b data-i18n="Public Relay warning">Public Relay warning</b><span data-i18n="This Relay operator controls the server software and can observe or alter brokered MCP traffic. Do not connect sensitive workspaces or secrets to any public instance, including one operated by the project author. For high-trust use, connect only long enough to bootstrap your own private Relay.">This Relay operator controls the server software and can observe or alter brokered MCP traffic. Do not connect sensitive workspaces or secrets to any public instance, including one operated by the project author. For high-trust use, connect only long enough to bootstrap your own private Relay.</span></div>{{end}}
<section class="section" id="install-agent"><div class="section-heading"><div><span class="eyebrow" data-i18n="Step 1">Step 1</span><h2 data-i18n="Install and connect your device">Install and connect your device</h2></div><p data-i18n="Choose the operating system of the controlled device, not the computer running your AI client.">Choose the operating system of the controlled device, not the computer running your AI client.</p></div>
<nav class="connect-platforms" aria-label="Operating systems" data-i18n-aria-label="Operating systems"><a href="#linux">Linux</a><a href="#windows">Windows</a><a href="#android">Android / Termux</a><a href="#macos">macOS</a></nav>
<div class="steps">
<section class="step connect-platform" id="linux"><div class="connect-heading"><h3>Linux</h3><span class="status ok">amd64 / arm64</span></div><p data-i18n="Install the verified binary as your normal user, then create a read-only configuration.">Install the verified binary as your normal user, then create a read-only configuration.</p>
<div class="copy-row"><code class="command" id="install-command">curl -fsSL {{.ShellInstallURL}} | sh</code><button class="copy-button" type="button" data-copy-target="install-command" data-i18n="Copy">Copy</button></div>
{{define "interactive-setup"}}<ol class="connect-instructions"><li data-i18n="Run the command printed by the installer. On first launch, press Enter to set up the device.">Run the command printed by the installer. On first launch, press Enter to set up the device.</li><li><span data-i18n="Use this Relay URL:">Use this Relay URL:</span> <code>{{.PublicURL}}</code></li><li data-i18n="Choose a workspace and keep the read-only profile. On the dashboard, press Enter to start the background Agent or m to sign in manually and start.">Choose a workspace and keep the read-only profile. On the dashboard, press Enter to start the background Agent or m to sign in manually and start.</li></ol>{{end}}
{{template "interactive-setup" .}}
<details><summary data-i18n="Alternative: set up a read-only workspace with commands">Alternative: set up a read-only workspace with commands</summary>
<div class="copy-row"><code class="command" id="agent-setup-command">mkdir -p "$HOME/cwc-workspace"
cwc_bin="$HOME/.local/bin/cwc"
[ -x "$cwc_bin" ] || cwc_bin="$HOME/.local/bin/chat-with-cli"
"$cwc_bin" agent setup --relay {{.ShellRelay}} --root "$HOME/cwc-workspace" --profile read-only --install-systemd
"$cwc_bin" connect</code><button class="copy-button" type="button" data-copy-target="agent-setup-command" data-i18n="Copy">Copy</button></div>
<p class="muted" data-i18n="Sign in in your browser and choose the local approval mode. Use the configured profile for read-only access. Replace the workspace path as needed.">Sign in in your browser and choose the local approval mode. Use the configured profile for read-only access. Replace the workspace path as needed.</p></details>
<details><summary data-i18n="Optional: start at login with systemd">Optional: start at login with systemd</summary><p data-i18n="Choose to write the systemd user unit during setup. Review your settings and stop any running Agent before enabling the service.">Choose to write the systemd user unit during setup. Review your settings and stop any running Agent before enabling the service.</p><div class="copy-row"><code class="command" id="linux-service-command">cwc_bin="$HOME/.local/bin/cwc"
[ -x "$cwc_bin" ] || cwc_bin="$HOME/.local/bin/chat-with-cli"
"$cwc_bin" doctor
systemctl --user daemon-reload
systemctl --user enable --now chat-with-cli-agent.service</code><button class="copy-button" type="button" data-copy-target="linux-service-command" data-i18n="Copy">Copy</button></div></details><div class="actions"><a class="button text" href="{{.GitHub}}/blob/main/docs/install.md" data-i18n="Install documentation">Install documentation</a></div></section>
<section class="step connect-platform" id="windows"><div class="connect-heading"><h3>Windows</h3><span class="status ok">x64 · PowerShell 5.1+</span></div>
<p class="muted" data-i18n="The installer creates a read-write profile without an extra shell sandbox and asks for confirmation. Foreground mode uses local interactive approvals. No administrator access is required. Native Windows ARM64 and full Windows GUI control are not currently supported.">The installer creates a read-write profile without an extra shell sandbox and asks for confirmation. Foreground mode uses local interactive approvals. No administrator access is required. Native Windows ARM64 and full Windows GUI control are not currently supported.</p>
{{if .WindowsPackage}}<p data-i18n="Open PowerShell as the normal signed-in Windows user. This one-line command downloads the Windows package, verifies the bundled executable in the installer, and starts an interactive OAuth connection.">Open PowerShell as the normal signed-in Windows user. This one-line command downloads the Windows package, verifies the bundled executable in the installer, and starts an interactive OAuth connection.</p><div class="copy-row"><code class="command" id="windows-install-command">{{.WindowsCommand}}</code><button class="copy-button" type="button" data-copy-target="windows-install-command" data-i18n="Copy">Copy</button></div>
<p data-i18n="Press M at the installer prompt for manual sign-in. If setup or sign-in fails, press R to retry.">Press M at the installer prompt for manual sign-in. If setup or sign-in fails, press R to retry.</p>
<details><summary data-i18n="Alternative: install from a ZIP file">Alternative: install from a ZIP file</summary><div class="actions"><a class="button tonal" href="/downloads/chat-with-cli-windows-amd64.zip" data-i18n="Download Windows package">Download Windows package</a></div>{{else}}<p class="muted" data-i18n="This Relay does not host a Windows package. Download the Windows x64 ZIP from a release that includes it, extract it, and run the command below.">This Relay does not host a Windows package. Download the Windows x64 ZIP from a release that includes it, extract it, and run the command below.</p>{{end}}
<p data-i18n="Extract the ZIP, open PowerShell in that folder, and run:">Extract the ZIP, open PowerShell in that folder, and run:</p><div class="copy-row"><code class="command" id="windows-local-command">powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\install-windows.ps1 -Relay {{.PowerShellRelay}} -Foreground</code><button class="copy-button" type="button" data-copy-target="windows-local-command" data-i18n="Copy">Copy</button></div>
{{if .WindowsPackage}}</details>{{end}}
<details><summary data-i18n="Optional: unattended startup or existing installation">Optional: unattended startup or existing installation</summary><p data-i18n="For background installation, omit -Foreground. This starts a per-user scheduled task at Windows sign-in. For an existing installation, rerun the same installer to resume or edit settings; stop any running Agent before starting another.">For background installation, omit -Foreground. This starts a per-user scheduled task at Windows sign-in. For an existing installation, rerun the same installer to resume or edit settings; stop any running Agent before starting another.</p><p data-i18n="The Windows backend supports command-line tasks and downstream MCPs; it is not a native Windows desktop-control backend.">The Windows backend supports command-line tasks and downstream MCPs; it is not a native Windows desktop-control backend.</p></details><div class="actions"><a class="button text" href="{{.GitHub}}/releases" data-i18n="Open releases">Open releases</a><a class="button text" href="{{.GitHub}}/blob/main/docs/windows-agent.md" data-i18n="Windows installation guide">Windows installation guide</a></div></section>
<section class="step connect-platform" id="android"><div class="connect-heading"><h3>Android / Termux</h3><span class="status ok">arm64</span></div><p data-i18n="In Termux, install the prerequisites and the native Android build. Do not use the Linux arm64 binary.">In Termux, install the prerequisites and the native Android build. Do not use the Linux arm64 binary.</p><div class="copy-row"><code class="command" id="android-install-command">pkg install -y curl coreutils
curl -fsSL {{.ShellInstallURL}} | sh</code><button class="copy-button" type="button" data-copy-target="android-install-command" data-i18n="Copy">Copy</button></div>
{{template "interactive-setup" .}}
<details><summary data-i18n="Alternative: set up a read-only workspace with commands">Alternative: set up a read-only workspace with commands</summary>
<div class="copy-row"><code class="command" id="android-connect-command">mkdir -p "$HOME/cwc-workspace"
cwc_bin=cwc
command -v "$cwc_bin" >/dev/null 2>&amp;1 || cwc_bin=chat-with-cli
"$cwc_bin" agent setup --relay {{.ShellRelay}} --root "$HOME/cwc-workspace" --profile read-only
"$cwc_bin" connect --manual-oauth</code><button class="copy-button" type="button" data-copy-target="android-connect-command" data-i18n="Copy">Copy</button></div></details><p class="muted" data-i18n="Open the printed authorization URL in a browser and paste the final localhost callback URL into Termux. Keep the Agent running. Android does not use systemd; background survival depends on device power management.">Open the printed authorization URL in a browser and paste the final localhost callback URL into Termux. Keep the Agent running. Android does not use systemd; background survival depends on device power management.</p><div class="actions"><a class="button text" href="{{.GitHub}}/blob/main/docs/android-computer-use.md" data-i18n="Android Computer Use guide">Android Computer Use guide</a></div></section>
<section class="step connect-platform" id="macos"><div class="connect-heading"><h3>macOS</h3><span class="status warn" data-i18n="Not natively supported">Not natively supported</span></div><p data-i18n="There is no native macOS Agent release yet. You can run a Linux VM and follow the Linux guide, or use your Mac as an MCP client for another supported device. A VM cannot control the macOS host desktop.">There is no native macOS Agent release yet. You can run a Linux VM and follow the Linux guide, or use your Mac as an MCP client for another supported device. A VM cannot control the macOS host desktop.</p></section>
</div></section>
<section class="section" id="connect-client"><div class="section-heading"><div><span class="eyebrow" data-i18n="Step 2">Step 2</span><h2 data-i18n="Connect your AI client">Connect your AI client</h2></div><p data-i18n="Chat with CLI is a standard remote MCP server, not a ChatGPT-only service.">Chat with CLI is a standard remote MCP server, not a ChatGPT-only service.</p></div>
<div class="step"><b data-i18n="Account MCP server URL">Account MCP server URL</b><div class="copy-row"><code class="command" id="mcp-endpoint">{{.PublicURL}}/mcp</code><button class="copy-button" type="button" data-copy-target="mcp-endpoint" data-i18n="Copy">Copy</button></div><div class="meta"><span data-i18n="Transport">Transport</span><b>Streamable HTTP</b><span data-i18n="Authentication">Authentication</span><b>OAuth 2.0</b><span data-i18n="Name">Name</span><b>Chat with CLI</b></div><p class="muted" data-i18n="Use your CWC account to authorize the connection. The account endpoint lists owned and explicitly shared devices. Do not append credentials to the URL.">Use your CWC account to authorize the connection. The account endpoint lists owned and explicitly shared devices. Do not append credentials to the URL.</p></div>
<div class="steps connect-client-steps">
<section class="step"><h3 data-i18n="ChatGPT: add a custom App or Plugin">ChatGPT: add a custom App or Plugin</h3><p data-i18n="Use ChatGPT on the web and check that your account or workspace permits custom MCP servers. The UI can vary by plan and rollout.">Use ChatGPT on the web and check that your account or workspace permits custom MCP servers. The UI can vary by plan and rollout.</p>
<h4 data-i18n="Legacy Apps interface">Legacy Apps interface</h4><ol class="connect-instructions"><li data-i18n="Open Settings, choose Apps, open Advanced settings, and enable Developer mode if available.">Open Settings, choose Apps, open Advanced settings, and enable Developer mode if available.</li><li data-i18n="Return to Apps and choose Create (or Add app). Set the name to Chat with CLI and paste the MCP server URL above.">Return to Apps and choose Create (or Add app). Set the name to Chat with CLI and paste the MCP server URL above.</li><li data-i18n="Choose OAuth, acknowledge the risk warning, scan tools if offered, and sign in to your CWC account. Create the app.">Choose OAuth, acknowledge the risk warning, scan tools if offered, and sign in to your CWC account. Create the app.</li><li data-i18n="In a new conversation, select Chat with CLI from the available apps. If required, enable Developer mode in the conversation.">In a new conversation, select Chat with CLI from the available apps. If required, enable Developer mode in the conversation.</li></ol>
<h4 data-i18n="New Plugins interface">New Plugins interface</h4><ol class="connect-instructions"><li data-i18n="Open Plugins, choose the plus button, then Add custom MCP server. This flow may not require Developer mode.">Open Plugins, choose the plus button, then Add custom MCP server. This flow may not require Developer mode.</li><li data-i18n="Enter the name and URL above, select OAuth, review the warning, and create the plugin. Complete CWC authorization and review discovered tools.">Enter the name and URL above, select OAuth, review the warning, and create the plugin. Complete CWC authorization and review discovered tools.</li><li data-i18n="Add or enable the plugin in a conversation. Workspace admins may need to approve access or publish it first.">Add or enable the plugin in a conversation. Workspace admins may need to approve access or publish it first.</li></ol><p class="muted" data-i18n="If the creation option is missing, check your subscription, workspace permissions and available interface. Refresh or rescan tools after changing the server.">If the creation option is missing, check your subscription, workspace permissions and available interface. Refresh or rescan tools after changing the server.</p><div class="actions"><a class="button tonal" href="https://chatgpt.com/" rel="noreferrer" data-i18n="Open ChatGPT">Open ChatGPT</a><a class="button text" href="https://help.openai.com/en/articles/12584461" rel="noreferrer" data-i18n="Official ChatGPT setup guide">Official ChatGPT setup guide</a></div></section>
<section class="step"><h3 data-i18n="Claude and other MCP clients">Claude and other MCP clients</h3><p data-i18n="For Claude, open the Connectors settings and add a custom remote connector, if your account permits it. Use the same HTTPS MCP URL and complete OAuth.">For Claude, open the Connectors settings and add a custom remote connector, if your account permits it. Use the same HTTPS MCP URL and complete OAuth.</p><div class="actions"><a class="button text" href="https://support.claude.com/en/articles/11175166" rel="noreferrer" data-i18n="Official Claude setup guide">Official Claude setup guide</a></div><p data-i18n="For any other AI service or client, add a remote Streamable HTTP MCP server with OAuth support. The client must support the Relay's OAuth discovery, dynamic client registration and PKCE. Stdio-only clients need a compatible bridge.">For any other AI service or client, add a remote Streamable HTTP MCP server with OAuth support. The client must support the Relay's OAuth discovery, dynamic client registration and PKCE. Stdio-only clients need a compatible bridge.</p><h4>Codex CLI</h4><div class="copy-row"><code class="command" id="codex-mcp-command">codex mcp add chat-with-cli --url {{.ShellRelay}}/mcp</code><button class="copy-button" type="button" data-copy-target="codex-mcp-command" data-i18n="Copy">Copy</button></div><p class="muted" data-i18n="Complete OAuth when prompted, then check the MCP server and its tools in your client. Support for individual tools and images depends on the client.">Complete OAuth when prompted, then check the MCP server and its tools in your client. Support for individual tools and images depends on the client.</p></section>
<section class="step"><h3 data-i18n="Verify the connection">Verify the connection</h3><p data-i18n="In your AI client, ask it to list your devices using devices_list and inspect the chosen device with system_info. Check the Agent is online before trying write or execution tools.">In your AI client, ask it to list your devices using devices_list and inspect the chosen device with system_info. Check the Agent is online before trying write or execution tools.</p><div class="actions"><a class="button tonal" href="/account" data-i18n="My account">My account</a><a class="button text" href="{{.GitHub}}/blob/main/docs/chatgpt.md" data-i18n="MCP troubleshooting">MCP troubleshooting</a></div></section></div></section>
<section class="section"><div class="step"><b data-i18n="Prefer self-hosting for sensitive access">Prefer self-hosting for sensitive access</b><p data-i18n="Keep the private Relay's owner password and setup token out of public Relay traffic.">Keep the private Relay's owner password and setup token out of public Relay traffic.</p><div class="actions"><a class="button tonal" href="{{.GitHub}}/blob/main/docs/self-host-with-chatgpt.md" rel="noreferrer" data-i18n="Self-hosting guide">Self-hosting guide</a></div></div></section></main><footer class="footer"><span><a href="/" data-i18n="Back to home">Back to home</a> · <a href="/account" data-i18n="My account">My account</a></span><span><a href="/docs" data-i18n="Documentation">Documentation</a></span></footer></div></body></html>`))

var setupTemplateV2 = template.Must(template.New("setup-v2").Parse(`<!doctype html>
<html lang="en" data-locale="{{.Locale}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title data-i18n="Set up Chat with CLI">Set up Chat with CLI</title><link rel="stylesheet" href="/assets/app.css?v=content"><script src="/assets/app.js?v=content" defer></script></head>
<body><div class="page compact"><header class="topbar"><a class="brand" href="/"><span class="brand-mark" aria-hidden="true">⌁</span><span class="brand-name">Chat with CLI</span></a><div class="ui-controls" data-ui-controls></div></header><main><div class="page-header"><span class="eyebrow" data-i18n="First run">First run</span><h1 data-i18n="First-run setup">First-run setup</h1><p data-i18n="Create the first administrator and choose how this Relay accepts users. This page permanently disappears after successful setup.">Create the first administrator and choose how this Relay accepts users. This page permanently disappears after successful setup.</p></div><div class="steps"><div class="step"><b data-i18n="1 · Local token">1 · Local token</b><span class="muted" data-i18n="Read the protected setup-token file on the Relay host.">Read the protected setup-token file on the Relay host.</span></div><div class="step"><b data-i18n="2 · Owner account">2 · Owner account</b><span class="muted" data-i18n="Create a strong administrator password.">Create a strong administrator password.</span></div><div class="step"><b data-i18n="3 · Add devices">3 · Add devices</b><span class="muted" data-i18n="Sign in, then pair workstations with immutable IDs.">Sign in, then pair workstations with immutable IDs.</span></div></div><div class="warning"><b data-i18n="Keep the setup token local.">Keep the setup token local.</b> <span data-i18n="Do not paste it into chat, logs, tickets, or command arguments. It is single-use and removed after successful initialization.">Do not paste it into chat, logs, tickets, or command arguments. It is single-use and removed after successful initialization.</span></div><form class="surface" method="post" action="/setup"><input type="hidden" name="csrf_token" value="{{.CSRFToken}}"><label><span data-i18n="One-time setup token">One-time setup token</span><input name="setup_token" autocomplete="one-time-code" required></label><label><span data-i18n="Owner username">Owner username</span><input name="username" autocomplete="username" value="owner" minlength="3" maxlength="64" required></label><label><span data-i18n="Owner password">Owner password</span><input type="password" name="password" autocomplete="new-password" minlength="12" maxlength="1024" required><small data-i18n="Minimum 12 characters. The Relay stores an Argon2id hash, not this password.">Minimum 12 characters. The Relay stores an Argon2id hash, not this password.</small></label><label><span data-i18n="Instance mode">Instance mode</span><select name="mode"><option value="private" data-i18n="Private — recommended">Private — recommended</option><option value="public" data-i18n="Public — multi-user">Public — multi-user</option></select></label><label class="check"><input type="checkbox" name="registration" value="open"><span data-i18n="Enable public self-registration immediately. Leave this off unless you intentionally operate a public multi-user Relay.">Enable public self-registration immediately. Leave this off unless you intentionally operate a public multi-user Relay.</span></label><button class="primary" type="submit" data-i18n="Create owner and finish setup">Create owner and finish setup</button></form><p class="muted"><span data-i18n="After setup, sign in to">After setup, sign in to</span> <code>/admin</code><span data-i18n="to review security controls before connecting a workstation."> to review security controls before connecting a workstation.</span></p></main><footer class="footer"><a href="/" data-i18n="Back to home">Back to home</a><a href="/docs" data-i18n="Documentation">Documentation</a></footer></div></body></html>`))

func (s *Server) setupAvailable() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.setupTokenHash != "" && len(s.users) == 0
}

func (s *Server) handleLanding(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.Lock()
	version, mode, github := s.cfg.Version, s.cfg.Mode, s.cfg.GitHubURL
	degraded := s.persistenceFault
	s.mu.Unlock()
	if version == "" {
		version = "development"
	}
	if github == "" {
		github = "https://github.com/ifloppy/chat-with-cli"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	s.mu.Lock()
	adsenseClientID, adsenseSlot := strings.TrimSpace(s.cfg.AdSenseClientID), strings.TrimSpace(s.cfg.AdSenseSlot)
	s.mu.Unlock()
	current, loggedIn := s.sessionUser(r)
	_ = executeTemplateWithUINonce(w, r, landingTemplate, landingPageData{Version: version, Mode: mode, Admin: loggedIn && current.Admin, GitHubURL: github, PublicURL: strings.TrimRight(s.base.String(), "/"), SetupAvailable: s.setupAvailable(), Degraded: degraded, Locale: uiLocale(r), AdSenseClientID: adsenseClientID, AdSenseSlot: adsenseSlot})
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.Lock()
	public := s.cfg.Mode == ModePublic
	github := s.cfg.GitHubURL
	s.mu.Unlock()
	if github == "" {
		github = "https://github.com/ifloppy/chat-with-cli"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	current, loggedIn := s.sessionUser(r)
	base := strings.TrimRight(s.base.String(), "/")
	_ = executeTemplateWithUINonce(w, r, connectTemplateV2, map[string]any{"Public": public, "Admin": loggedIn && current.Admin, "PublicURL": base, "GitHub": strings.TrimRight(github, "/"), "Locale": uiLocale(r), "WindowsPackage": s.windowsPackageAvailable(), "WindowsCommand": windowsInstallCommand(base), "ShellRelay": quoteShell(base), "ShellInstallURL": quoteShell(base + "/install.sh"), "PowerShellRelay": quotePowerShell(base)})
}

func (s *Server) handleDocs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.Lock()
	github := s.cfg.GitHubURL
	s.mu.Unlock()
	if github == "" {
		github = "https://github.com/ifloppy/chat-with-cli"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	current, loggedIn := s.sessionUser(r)
	_ = executeTemplateWithUINonce(w, r, docsTemplateV2, map[string]any{"Base": strings.TrimRight(github, "/"), "Admin": loggedIn && current.Admin, "Locale": uiLocale(r)})
}

func (s *Server) setSetupCSRFCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{Name: setupCSRFCookie, Value: token, Path: "/setup", MaxAge: int(pendingLifetime.Seconds()), HttpOnly: true, Secure: s.base.Scheme == "https", SameSite: http.SameSiteStrictMode})
}

func doubleSubmitMatches(r *http.Request, cookieName string) bool {
	cookie, err := r.Cookie(cookieName)
	if err != nil || cookie.Value == "" {
		return false
	}
	value := r.FormValue("csrf_token")
	return value != "" && len(cookie.Value) == len(value) && subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(value)) == 1
}

func (s *Server) handleSetupGET(w http.ResponseWriter, r *http.Request) {
	if !s.setupAvailable() {
		http.NotFound(w, r)
		return
	}
	token := randomToken(24)
	s.setSetupCSRFCookie(w, token)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = executeTemplateWithUINonce(w, r, setupTemplateV2, map[string]string{"CSRFToken": token, "Locale": uiLocale(r)})
}

func (s *Server) handleSetupPOST(w http.ResponseWriter, r *http.Request) {
	if !s.allowRate(r, "setup", 10, time.Minute) {
		rateLimited(w, 60)
		return
	}
	if !s.setupAvailable() {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	if err := r.ParseForm(); err != nil || !doubleSubmitMatches(r, setupCSRFCookie) {
		http.Error(w, "invalid setup form", http.StatusForbidden)
		return
	}
	provided := r.Form.Get("setup_token")
	mode, err := normalizeMode(r.Form.Get("mode"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if s.cfg.ModeConfigured && mode != s.cfg.Mode {
		http.Error(w, "instance mode is fixed by the Relay configuration; update the configured instance mode before setup", http.StatusBadRequest)
		return
	}
	if len(provided) < 16 || len(provided) > 256 {
		http.Error(w, "invalid setup token", http.StatusForbidden)
		return
	}
	if err := validatePassword(r.Form.Get("password")); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	registrationOpen := r.Form.Get("registration") == "open"
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.users) != 0 || s.setupTokenHash == "" || subtle.ConstantTimeCompare([]byte(s.setupTokenHash), []byte(tokenKey(provided))) != 1 {
		http.Error(w, "invalid or expired setup token", http.StatusForbidden)
		return
	}
	snapshot := s.snapshotMutableStateLocked()
	user, err := s.createUserLocked(r.Form.Get("username"), r.Form.Get("password"), true)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.cfg.Mode = mode
	s.registrationEnabled = mode == ModePublic && registrationOpen
	s.setupTokenHash = ""
	s.recordSecurityLocked(SecurityEvent{Event: "setup_completed", User: user.Username, RemoteIP: requestIP(r, s.trustedProxies), Success: true})
	if err := s.saveOrRollbackLocked(snapshot); err != nil {
		http.Error(w, "failed to persist setup", http.StatusInternalServerError)
		return
	}
	if s.setupTokenPath != "" {
		if info, err := os.Lstat(s.setupTokenPath); err == nil && info.Mode().IsRegular() {
			_ = os.Remove(s.setupTokenPath)
		}
	}
	// The owner is intentionally not issued a bearer credential in the setup
	// response. The browser signs in through the normal admin session flow.
	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

func (s *Server) recordSecurityLocked(event SecurityEvent) {
	if event.Time.IsZero() {
		event.Time = time.Now().UTC()
	}
	if len(event.User) > 128 {
		event.User = event.User[:128]
	}
	if len(event.Device) > 128 {
		event.Device = event.Device[:128]
	}
	if len(s.securityEvents) >= 200 {
		copy(s.securityEvents, s.securityEvents[len(s.securityEvents)-199:])
		s.securityEvents = s.securityEvents[:199]
	}
	s.securityEvents = append(s.securityEvents, event)
}
