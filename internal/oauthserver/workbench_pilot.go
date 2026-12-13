package oauthserver

import (
	"errors"
	"html/template"
	"net/http"
	"sort"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/relay"
)

// workbenchPilot is intentionally not registered by the normal Relay mux.
// Only a caller that can provide real, isolated feature backends should
// advertise those feature bits. Browser login never enables a feature alone.
type workbenchPilot struct {
	access    *workbenchAccess
	broker    *relay.Broker
	available workbenchFeatures
}

func newWorkbenchPilot(s *Server, available workbenchFeatures) *workbenchPilot {
	return &workbenchPilot{access: newWorkbenchAccess(s), available: available & workbenchKnown}
}

func (p *workbenchPilot) registerGrantRoutes(mux *http.ServeMux) {
	if p.available == 0 {
		return
	}
	mux.HandleFunc("GET /account/workbench", p.page)
	mux.HandleFunc("POST /account/workbench/grants", p.grantAction)
}

// WorkbenchPilotConfig must be explicitly supplied by the relay operator.
type WorkbenchPilotConfig struct {
	Terminal, Desktop bool
}

// RegisterWorkbenchPilot attaches the invite controls and explicitly enabled
// features to the control mux. It never grants any additional rights to legacy
// device shares and does not start a provider on a workstation.
func (s *Server) RegisterWorkbenchPilot(mux *http.ServeMux, broker *relay.Broker, cfg WorkbenchPilotConfig) error {
	var features workbenchFeatures
	if cfg.Terminal {
		features |= workbenchTerminal
	}
	if cfg.Desktop {
		features |= workbenchDesktop
	}
	if features == 0 {
		return nil
	}
	if mux == nil || broker == nil || s.cfg.Mode != ModePublic || s.base.Scheme != "https" {
		return errors.New("workbench requires a public Relay HTTPS account origin and active broker")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.workbenchEnabled {
		return errors.New("workbench already registered")
	}
	p := newWorkbenchPilot(s, features)
	p.broker = broker
	if cfg.Terminal {
		p.registerTerminalRoutes(mux)
	}
	if cfg.Desktop {
		p.registerDesktop(mux)
	}
	p.registerGrantRoutes(mux)
	s.workbenchEnabled = true
	return nil
}

type workbenchFeatureChoice struct {
	Bit               workbenchFeatures
	Name, Label, Open string
}

var workbenchChoices = []workbenchFeatureChoice{
	{workbenchTerminal, "terminal", "Terminal", "/account/workbench/terminal/open"},
	{workbenchDesktop, "desktop", "Dedicated desktop", "/account/workbench/desktop/open"},
}

func (p *workbenchPilot) choices(f workbenchFeatures) []workbenchFeatureChoice {
	out := make([]workbenchFeatureChoice, 0, len(workbenchChoices))
	for _, c := range workbenchChoices {
		if c.Bit&f&p.available != 0 {
			out = append(out, c)
		}
	}
	return out
}

func (p *workbenchPilot) parseChoices(names []string) workbenchFeatures {
	var out workbenchFeatures
	for _, name := range names {
		var bit workbenchFeatures
		for _, c := range workbenchChoices {
			if c.Name == name {
				bit = c.Bit
				break
			}
		}
		if bit == 0 || p.available&bit == 0 || out&bit != 0 {
			return 0
		}
		out |= bit
	}
	return out
}

func workbenchBrowserHandle(r *http.Request) string {
	cookies := r.CookiesNamed(sessionCookie)
	if len(cookies) != 1 || cookies[0].Value == "" {
		return ""
	}
	return tokenKey(cookies[0].Value)
}

type workbenchGrantRow struct {
	Channel, Route, Device, Recipient, RecipientName, OwnerName, GrantID, Expires string
	AllowAccept, DifferentBrowser                                                 bool
	Choices                                                                       []workbenchFeatureChoice
}

type workbenchPage struct {
	CSRF            string
	Targets, Grants []workbenchGrantRow
	Options         []workbenchFeatureChoice
}

func (p *workbenchPilot) page(w http.ResponseWriter, r *http.Request) {
	handle := workbenchBrowserHandle(r)
	now := time.Now()
	s := p.access.server
	s.mu.Lock()
	user := p.access.userLocked(handle, now)
	if user == "" || s.cfg.Mode != ModePublic {
		s.mu.Unlock()
		http.Error(w, "workbench unavailable", http.StatusForbidden)
		return
	}
	data := workbenchPage{Options: p.choices(p.available), CSRF: p.access.csrfToken(handle)}
	deviceName := func(route string) string {
		if name := s.deviceRecords[route].DisplayName; name != "" {
			return name
		}
		return route
	}
	for route, owner := range s.devices {
		if owner != user || !s.deviceAccessLocked(user, route, "mcp", now) {
			continue
		}
		data.Targets = append(data.Targets, workbenchGrantRow{Route: route, Device: deviceName(route), Recipient: user, RecipientName: "This account"})
	}
	for _, sh := range s.deviceShares {
		if sh.OwnerID != user || !s.hasAcceptedShareLocked(sh.RecipientID, sh.Route, now) || !s.deviceAccessLocked(user, sh.Route, "mcp", now) {
			continue
		}
		data.Targets = append(data.Targets, workbenchGrantRow{Route: sh.Route, Device: deviceName(sh.Route), Recipient: sh.RecipientID, RecipientName: s.users[sh.RecipientID].Username})
	}
	for _, g := range p.access.grants {
		if g.owner != user && g.recipient != user || !p.access.liveLocked(g, now) {
			continue
		}
		row := workbenchGrantRow{Route: g.route, Device: deviceName(g.route), Recipient: g.recipient, RecipientName: s.users[g.recipient].Username, OwnerName: s.users[g.owner].Username, GrantID: g.id, Expires: g.expires.UTC().Format("15:04 UTC"), Choices: p.choices(g.features)}
		if g.recipient == user {
			row.AllowAccept = g.acceptedBy == ""
			row.DifferentBrowser = g.acceptedBy != "" && g.acceptedBy != handle
			if g.acceptedBy == handle {
				row.Channel = "accepted"
			}
		}
		data.Grants = append(data.Grants, row)
	}
	s.mu.Unlock()
	sort.Slice(data.Targets, func(i, j int) bool {
		x, y := data.Targets[i], data.Targets[j]
		return x.Device+"\x00"+x.RecipientName+"\x00"+x.Route < y.Device+"\x00"+y.RecipientName+"\x00"+y.Route
	})
	sort.Slice(data.Grants, func(i, j int) bool { return data.Grants[i].GrantID < data.Grants[j].GrantID })
	w.Header().Set("Cache-Control", "no-store")
	// Keep the Origin on same-origin navigation POSTs; never send a
	// cross-origin referrer from the workbench control page.
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	http.SetCookie(w, &http.Cookie{
		Name: workbenchCSRFCookie, Value: data.CSRF, Path: "/account/workbench",
		MaxAge: int(sessionLifetime.Seconds()), HttpOnly: true,
		Secure: s.base.Scheme == "https", SameSite: http.SameSiteStrictMode,
	})
	_ = workbenchPilotTemplate.Execute(w, data)
}

func (p *workbenchPilot) grantAction(w http.ResponseWriter, r *http.Request) {
	s := p.access.server
	if !s.allowRate(r, "workbench-grants", 60, time.Minute) {
		rateLimited(w, 60)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if r.ParseForm() != nil || len(r.URL.Query()) != 0 || workbenchBrowserHandle(r) == "" || p.access.browser(r) == "" {
		http.Error(w, "invalid workbench form", http.StatusForbidden)
		return
	}
	val := func(key string) string {
		if a := r.PostForm[key]; len(a) == 1 {
			return a[0]
		}
		return ""
	}
	route, rec, grant := val("route"), val("recipient"), val("grant_id")
	ok := false
	switch val("action") {
	case "invite":
		features := p.parseChoices(r.PostForm["feature"])
		var ttl time.Duration
		switch val("duration") {
		case "15":
			ttl = 15 * time.Minute
		case "30":
			ttl = 30 * time.Minute
		case "60":
			ttl = time.Hour
		}
		ok = p.access.invite(r, route, rec, features, ttl) != ""
	case "accept":
		ok = p.access.accept(r, route, grant, p.parseChoices(r.PostForm["feature"]))
	case "revoke":
		ok = p.access.revoke(r, route, rec, grant)
	}
	if !ok {
		http.Error(w, "workbench action denied", http.StatusForbidden)
		return
	}
	http.Redirect(w, r, "/account/workbench", http.StatusSeeOther)
}

var workbenchPilotTemplate = template.Must(template.New("workbench-pilot").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>CWC workbench</title><link rel="stylesheet" href="/assets/app.css"></head>
<body><main class="page narrow"><a href="/account">Back to account</a><h1>CWC workbench</h1>
<p>Grant access only to a person you trust. Terminal input and desktop content transit the Relay and may be visible to its operator. Device invitations alone do not enable these features.</p>
<h2>Workstation invitations</h2>{{range .Grants}}{{$g := .}}<section class="card">
<h3>{{.Device}} · {{.RecipientName}}</h3><p>Owner: {{.OwnerName}}. Expires at {{.Expires}}.</p>
<ul>{{range .Choices}}<li>{{.Label}}</li>{{end}}</ul>
{{if .AllowAccept}}<form method="post" action="/account/workbench/grants"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><input type="hidden" name="route" value="{{.Route}}"><input type="hidden" name="grant_id" value="{{.GrantID}}">{{range .Choices}}<input type="hidden" name="feature" value="{{.Name}}">{{end}}<button name="action" value="accept">Accept these features</button></form>{{end}}
{{if .DifferentBrowser}}<p>This invitation was accepted in another browser session.</p>{{end}}
{{if eq .Channel "accepted"}}{{range .Choices}}<form method="post" action="{{.Open}}"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><input type="hidden" name="route" value="{{$g.Route}}"><input type="hidden" name="grant_id" value="{{$g.GrantID}}"><button>Open {{.Label}}</button></form>{{end}}{{end}}
<form method="post" action="/account/workbench/grants"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><input type="hidden" name="route" value="{{.Route}}"><input type="hidden" name="recipient" value="{{.Recipient}}"><input type="hidden" name="grant_id" value="{{.GrantID}}"><button name="action" value="revoke">Revoke workbench access</button></form>
</section>{{else}}<p>No current workbench invitations.</p>{{end}}
<h2>Give temporary access</h2>{{range .Targets}}<section class="card"><h3>{{.Device}} · {{.RecipientName}}</h3><form method="post" action="/account/workbench/grants">
<input type="hidden" name="csrf_token" value="{{$.CSRF}}"><input type="hidden" name="route" value="{{.Route}}"><input type="hidden" name="recipient" value="{{.Recipient}}"><fieldset><legend>Features to allow</legend>{{range $.Options}}<label><input type="checkbox" name="feature" value="{{.Name}}"> {{.Label}}</label> {{end}}</fieldset>
<label>Expires in <select name="duration"><option value="15">15 minutes</option><option value="30">30 minutes</option><option value="60">1 hour</option></select></label>
<button name="action" value="invite">Issue invitation</button></form></section>{{else}}<p>No eligible owned workstations or accepted device guests.</p>{{end}}
</main></body></html>`))
