package oauthserver

import (
	_ "embed"
	"errors"
	"html/template"
	"net/http"
	"slices"
	"sort"
	"strings"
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
	mux.HandleFunc("GET /account/workbench/style.css", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(workbenchPilotStyle)
	})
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
	Bit        workbenchFeatures
	Name, Open string
}

var workbenchChoices = []workbenchFeatureChoice{
	{workbenchTerminal, "terminal", "/account/workbench/terminal/open"},
	{workbenchDesktop, "desktop", "/account/workbench/desktop/open"},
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

type workbenchRecipient struct {
	ID, Name string
}

type workbenchGrantRow struct {
	Recipients                                                                    []workbenchRecipient
	State                                                                         string
	Offered                                                                       workbenchFeatures
	Channel, Route, Device, Recipient, RecipientName, OwnerName, GrantID, Expires string
	AllowAccept, DifferentBrowser                                                 bool
	Choices                                                                       []workbenchFeatureChoice
}

func (r workbenchGrantRow) Offers(bit workbenchFeatures) bool {
	return r.Offered&bit != 0
}

func (r workbenchGrantRow) SingleFeature() bool {
	return r.Offered == workbenchTerminal || r.Offered == workbenchDesktop
}

// Hints for the UI, never authority. The launch POST still verifies the
// browser, grant, current connection, advertised method and local provider.
func (r *workbenchGrantRow) describe(status DeviceStatus) {
	if r.State != "" {
		return
	}
	if status.Device != r.Route || !status.Online || status.ConnectedAt.IsZero() || status.ConnectionID == "" {
		r.State = "offline"
		return
	}
	for _, c := range r.Choices {
		method := (workbenchPermit{feature: c.Bit}).method()
		if method.Valid() && slices.Contains(status.Capabilities.Features, string(method)) {
			r.Offered |= c.Bit
		}
	}
	r.State = "online"
	if r.Offered == 0 {
		r.State = "not-enabled"
	}
}

type workbenchPage struct {
	Locale          string
	CSRF            string
	Targets, Grants []workbenchGrantRow
	Options         []workbenchFeatureChoice
	Ready, Outgoing bool
	HostDevice      string
	HostDisplay     string
}

func (p workbenchPage) Text(en, zh string) string {
	if p.Locale == "zh-CN" {
		return zh
	}
	return en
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
	locale := uiLocale(r)
	if locale == "auto" {
		locale = "en-US"
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get("Accept-Language"))), "zh") {
			locale = "zh-CN"
		}
	}
	data := workbenchPage{Locale: locale, Options: p.choices(p.available), CSRF: p.access.csrfToken(handle)}
	provider := s.statusProvider
	host := s.hostTerminal
	desktop := s.hostDesktop
	deviceName := func(route string) string {
		if name := s.deviceRecords[route].DisplayName; name != "" {
			return name
		}
		return route
	}
	// Render one status and one invitation form per owned device. Only
	// accepted shares can add another recipient; never default to a guest.
	targetByRoute := make(map[string]int)
	for route, owner := range s.devices {
		if owner != user || !s.deviceAccessLocked(user, route, "mcp", now) {
			continue
		}
		row := workbenchGrantRow{Route: route, Device: deviceName(route), Choices: data.Options}
		row.Recipients = []workbenchRecipient{{ID: user, Name: data.Text("This account", "我自己")}}
		rec := s.deviceRecords[route]
		switch {
		case s.persistenceFault || s.killSwitch || !s.agentEnabled:
			row.State = "paused"
		case rec.DevicePublicKey == "" || rec.OwnerID != user || route != "id/"+rec.ID:
			row.State = "legacy"
		}
		targetByRoute[route] = len(data.Targets)
		data.Targets = append(data.Targets, row)
	}
	for _, sh := range s.deviceShares {
		i, owned := targetByRoute[sh.Route]
		if !owned || sh.OwnerID != user || !s.hasAcceptedShareLocked(sh.RecipientID, sh.Route, now) {
			continue
		}
		row := &data.Targets[i]
		row.Recipients = append(row.Recipients, workbenchRecipient{ID: sh.RecipientID, Name: s.users[sh.RecipientID].Username})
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
		data.Outgoing = data.Outgoing || g.owner == user
		data.Grants = append(data.Grants, row)
	}
	s.mu.Unlock()
	var statuses map[string]DeviceStatus
	if provider != nil && len(data.Targets)+len(data.Grants) != 0 {
		statuses = provider()
	}
	for _, rows := range [][]workbenchGrantRow{data.Targets, data.Grants} {
		for i := range rows {
			rows[i].describe(statuses[rows[i].Route])
		}
	}
	for _, row := range data.Targets {
		data.Ready = data.Ready || row.Offered != 0
		if desktop.Enabled && user == desktop.OwnerID && row.Route == desktop.Route && (row.State == "online" || row.State == "not-enabled") && slices.Contains(statuses[row.Route].Capabilities.Features, "host-desktop-v1") {
			data.HostDisplay = row.Device
		}
		if host.Enabled && user == host.OwnerID && row.Route == host.Route && (row.State == "online" || row.State == "not-enabled") &&
			slices.Contains(statuses[row.Route].Capabilities.Features, "host-shell-v1") {
			data.HostDevice = row.Device
		}
		guests := row.Recipients[1:]
		sort.Slice(guests, func(i, j int) bool { return guests[i].Name < guests[j].Name })
	}
	sort.Slice(data.Targets, func(i, j int) bool {
		x, y := data.Targets[i], data.Targets[j]
		if (x.Offered != 0) != (y.Offered != 0) {
			return x.Offered != 0
		}
		return x.Device+"\x00"+x.Route < y.Device+"\x00"+y.Route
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
	_ = executeSecurityTemplate(w, r, workbenchPilotTemplate, data)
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
	target := "/account/workbench"
	if lang := val("lang"); lang == "zh-CN" || lang == "en-US" {
		target += "?lang=" + lang
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

//go:embed workbench_pilot.css
var workbenchPilotStyle []byte

//go:embed workbench_pilot.html
var workbenchPilotHTML string

var workbenchPilotTemplate = template.Must(template.New("workbench-pilot").Parse(workbenchPilotHTML))
