package oauthserver

import (
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"html/template"
	"net/http"
	"strconv"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/workbenchterm"
)

const terminalPrefix = "/account/workbench/terminal/"

//go:embed assets/terminal-vendor.js
var terminalEmulator []byte

//go:embed assets/terminal-vendor.css
var terminalEmulatorStyle []byte

//go:embed workbench_terminal.js
var terminalClient []byte

//go:embed workbench_terminal.css
var terminalStyle []byte

func (p *workbenchPilot) registerTerminalRoutes(mux *http.ServeMux) {
	if p.broker == nil || p.available&workbenchTerminal == 0 {
		return
	}
	asset := func(name, mime string, content []byte) {
		mux.HandleFunc("GET "+terminalPrefix+name, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", mime+"; charset=utf-8")
			w.Header().Set("Cache-Control", "no-cache")
			_, _ = w.Write(content)
		})
	}
	asset("vt.js", "text/javascript", terminalEmulator)
	asset("vt.css", "text/css", terminalEmulatorStyle)
	asset("app.js", "text/javascript", terminalClient)
	asset("app.css", "text/css", terminalStyle)
	for _, op := range []string{"open", "read", "write", "resize", "stop"} {
		mux.HandleFunc("POST "+terminalPrefix+op, func(w http.ResponseWriter, r *http.Request) {
			p.terminalAction(w, r, op)
		})
	}
}

func terminalHeaders(w http.ResponseWriter) string {
	w.Header().Set("Cache-Control", "no-store")
	// xterm 6.0.0 creates one fixed scrollbar stylesheet outside its
	// documentOverride. Permit only that exact stylesheet and the preceding
	// empty element before textContent is populated. Never allow unsafe-inline.
	const empty = "'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='"
	const scrollbar = "'sha256-hW4l9tClKU3dD9Mdgc1duaeMvKLN4Glw+NR24fzZPy4='"
	nonce := randomToken(24)
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; style-src 'self' "+empty+" "+scrollbar+" 'nonce-"+nonce+"'; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	return nonce
}

type terminalPage struct {
	Nonce, CSRF, Route, Grant, Session string
	Private, ProjectWrite, Host        bool
}

func (p *workbenchPilot) terminalAction(w http.ResponseWriter, r *http.Request, op string) {
	nonce := terminalHeaders(w)
	if !p.access.server.allowRate(r, "terminal-"+op, 480, time.Minute) {
		rateLimited(w, 60)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	if r.ParseForm() != nil || r.URL.RawQuery != "" {
		http.Error(w, "invalid terminal request", 400)
		return
	}
	for key, values := range r.PostForm {
		if len(values) != 1 {
			http.Error(w, "invalid terminal request", 400)
			return
		}
		switch key {
		case "csrf_token", "route", "grant_id", "session", "data", "bytes", "cols", "rows":
		default:
			http.Error(w, "invalid terminal field", 400)
			return
		}
	}
	val := r.PostForm.Get
	permit, ok := p.access.authorize(r, val("route"), val("grant_id"), workbenchTerminal)
	if !ok {
		http.Error(w, "terminal access denied", 403)
		return
	}
	req := workbenchterm.Request{Operation: op, ID: val("session"), Data: []byte(val("data"))}
	// Preserve control bytes and non-UTF8 input. Legacy text writes are
	// accepted, but combining both encodings is ambiguous and forbidden.
	if r.PostForm.Has("bytes") {
		input, err := base64.RawURLEncoding.Strict().DecodeString(val("bytes"))
		if op != "write" || r.PostForm.Has("data") || err != nil {
			http.Error(w, "invalid terminal bytes", http.StatusBadRequest)
			return
		}
		req.Data = input
	}
	if op == "resize" {
		cols, err1 := strconv.ParseUint(val("cols"), 10, 16)
		rows, err2 := strconv.ParseUint(val("rows"), 10, 16)
		if err1 != nil || err2 != nil {
			http.Error(w, "invalid terminal size", 400)
			return
		}
		req.Cols, req.Rows = uint16(cols), uint16(rows)
	}
	if len(req.ID) > 96 || !req.Valid() {
		http.Error(w, "invalid terminal operation", 400)
		return
	}
	body, _ := json.Marshal(req)
	result, err := p.dispatchWorkbench(r.Context(), permit, body)
	var reply workbenchterm.Reply
	if err != nil || json.Unmarshal(result, &reply) != nil || reply.ID == "" || len(reply.ID) > 96 || len(reply.Data) > 8192 ||
		(op != "open" && req.ID != reply.ID) || !p.access.stillAllowed(permit) {
		http.Error(w, "Terminal unavailable. Check the invitation and the device's isolated terminal provider.", http.StatusConflict)
		return
	}
	if op == "open" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = terminalTemplate.Execute(w, terminalPage{Nonce: nonce, CSRF: val("csrf_token"), Route: permit.grant.route, Grant: permit.grant.id, Session: reply.ID})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(reply)
}

var terminalTemplate = template.Must(template.New("terminal").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{if .Host}}主机终端 · Host terminal{{else if .Private}}Private device terminal{{else}}Isolated terminal{{end}} · CWC</title>
{{$base := "/account/workbench/terminal/"}}{{if .Host}}{{$base = "/account/host-terminal/"}}{{else if .Private}}{{$base = "/account/private-terminal/"}}{{end}}
<link rel="stylesheet" href="{{$base}}vt.css">
<link rel="stylesheet" href="{{$base}}app.css">
<script nonce="{{.Nonce}}" defer src="{{$base}}vt.js"></script>
<script nonce="{{.Nonce}}" defer src="{{$base}}app.js"></script></head>
<body><main><header>{{if .Host}}<a href="/account">← 我的设备</a>{{else if .Private}}<a href="/admin">← Admin</a>{{else}}<a href="/account/workbench">← Workbench</a>{{end}}<span id="state" role="status">Connecting…</span></header>
<section id="session" {{if .Host}}data-mode="host"{{else if .Private}}data-mode="owner"{{end}} data-csrf="{{.CSRF}}" data-route="{{.Route}}" data-grant="{{.Grant}}" data-id="{{.Session}}">
<div class="bar">{{if .Host}}<h1>主机终端</h1><span>Host · 真实用户会话</span>{{else if .Private}}<h1>Private device terminal</h1><span>Project · {{if .ProjectWrite}}read/write{{else}}read-only{{end}}</span>{{else}}<h1>Isolated terminal</h1><span>/work · scratch</span>{{end}}<output id="size">80 × 24</output></div>
<div class="viewport"><div id="screen" aria-label="Interactive terminal"></div></div>
<footer><div class="keys" role="group" aria-label="Terminal keys">
<button id="escape" disabled>Esc</button><button id="tab" disabled>Tab</button>
<button id="left" aria-label="Left" disabled>←</button><button id="up" aria-label="Up" disabled>↑</button>
<button id="down" aria-label="Down" disabled>↓</button><button id="right" aria-label="Right" disabled>→</button>
<button id="interrupt" disabled>Ctrl+C</button></div><button id="stop" disabled>Stop terminal</button></footer>
</section>
{{if .Host}}<p>真实主机权限，修改会保留。最多 5 分钟。Relay 可以看到输入和输出，请勿输入密钥。</p>{{else if .Private}}<p>Device project · up to 5 minutes. {{if .ProjectWrite}}Edits persist after you disconnect. {{end}}The Relay can see your session. Do not enter secrets.</p>{{else}}<p>No network or host files. Closing the page discards this workspace. The Relay can see your session. Do not enter secrets.</p>{{end}}
<noscript>Terminal input requires JavaScript. The session will close automatically.</noscript>
</main></body></html>`))
