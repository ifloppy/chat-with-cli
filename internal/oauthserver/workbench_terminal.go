package oauthserver

import (
	_ "embed"
	"encoding/json"
	"html/template"
	"net/http"
	"strconv"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/workbenchterm"
)

const terminalPrefix = "/account/workbench/terminal/"

//go:embed workbench_terminal.js
var terminalClient []byte

//go:embed workbench_terminal.css
var terminalStyle []byte

func (p *workbenchPilot) registerTerminalRoutes(mux *http.ServeMux) {
	if p.broker == nil || p.available&workbenchTerminal == 0 {
		return
	}
	mux.HandleFunc("GET "+terminalPrefix+"app.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(terminalClient)
	})
	mux.HandleFunc("GET "+terminalPrefix+"app.css", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(terminalStyle)
	})
	for _, op := range []string{"open", "read", "write", "resize", "stop"} {
		mux.HandleFunc("POST "+terminalPrefix+op, func(w http.ResponseWriter, r *http.Request) {
			p.terminalAction(w, r, op)
		})
	}
}

func (p *workbenchPilot) terminalAction(w http.ResponseWriter, r *http.Request, op string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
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
		case "csrf_token", "route", "grant_id", "session", "data", "cols", "rows":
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
		_ = terminalTemplate.Execute(w, struct{ CSRF, Route, Grant, Session string }{val("csrf_token"), permit.grant.route, permit.grant.id, reply.ID})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(reply)
}

var terminalTemplate = template.Must(template.New("terminal").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Isolated terminal · CWC</title><link rel="stylesheet" href="/account/workbench/terminal/app.css">
<script defer src="/account/workbench/terminal/app.js"></script></head>
<body><main><header><a href="/account/workbench">← Workbench</a><span id="state" role="status">Connecting…</span></header>
<h1>Isolated terminal</h1>
<p>Temporary Linux workspace. No host files or network. Input and output pass through the Relay. Do not enter secrets.</p>
<div id="session" data-csrf="{{.CSRF}}" data-route="{{.Route}}" data-grant="{{.Grant}}" data-id="{{.Session}}">
<div class="bar"><span>/work · scratch</span><output id="size">80 × 24</output></div>
<pre id="screen" aria-label="Terminal output" tabindex="0"></pre>
<div class="controls"><input id="line" autocomplete="off" autocapitalize="off" spellcheck="false" aria-label="Command" placeholder="Type a command and press Enter" maxlength="2048" disabled><button id="send" disabled>Send</button></div>
</div>
<footer><button id="interrupt" disabled>Ctrl+C</button><button id="stop" disabled>Stop terminal</button></footer>
<p>Line mode. Resizes with this window. Closing the page ends the session and removes its files.</p>
<noscript>Terminal input requires JavaScript. The session will close automatically.</noscript>
</main></body></html>`))
