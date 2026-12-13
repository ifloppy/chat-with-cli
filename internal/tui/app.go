// Package tui provides a detachable terminal control center.
// The UI never owns the Agent process, so quitting cannot interrupt MCP calls.
package tui

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/ifloppy/chat-with-cli/internal/config"
	"github.com/ifloppy/chat-with-cli/internal/mcpgateway"
	"github.com/ifloppy/chat-with-cli/internal/oauthclient"
	"github.com/mattn/go-runewidth"
)

var pages = []string{"Dashboard", "MCP Servers", "Logs", "Settings", "Help"}

type snapshot struct {
	registry     mcpgateway.Registry
	config       config.Values
	service      serviceState
	epoch        uint64
	agentProcess bool
	logs         []string
	auditLogs    []string
	err          error
}

type snapshotMsg snapshot
type tickMsg struct{}
type noticeMsg string
type managedAuthorizationMsg struct {
	err    error
	binary string
}
type commandDoneMsg struct {
	action string
	err    error
}

type Model struct {
	path                string
	configPath          string
	page                int
	cursor              int
	width               int
	height              int
	data                snapshot
	notice              string
	input               bool
	addInput            textinput.Model
	confirmDelete       bool
	confirmServiceStart bool
	startingAgent       bool
	stoppingAgent       bool
	checkingAgent       bool
	confirmStop         string
	reading             bool
	epoch               uint64
	logMode             int // 0=runtime, 1=tool audit metadata
	follow              bool
	initialized         bool
}

func New(configPath string) *Model {
	if configPath == "" {
		configPath = oauthclient.DefaultConfigPath()
	}
	input := textinput.New()
	input.Prompt = ""
	input.SetWidth(72)
	return &Model{path: filepath.Join(filepath.Dir(configPath), "mcp.json"), configPath: configPath, width: 80, height: 24, follow: true, addInput: input}
}

func Run(configPath string) error {
	_, err := tea.NewProgram(New(configPath)).Run()
	return err
}

func readSnapshot(configPath, registryPath string) tea.Cmd {
	return func() tea.Msg {
		var s snapshot
		s.registry, s.err = mcpgateway.Load(registryPath)
		values, err := config.LoadOptional(configPath)
		if err == nil {
			s.config = values
		} else if s.err == nil {
			s.err = err
		}
		s.service = managedState(configPath)
		s.agentProcess = s.service.External || (!s.service.Active && otherAgentProcessPresent())
		if s.agentProcess {
			s.service.Label = "local Agent detected (not managed here)"
		}
		if nativeAgentBackend {
			s.logs = readNativeAgentLogs(configPath, 100)
		} else {
			s.logs = readJournalLines(100)
		}
		dir, _ := os.UserHomeDir()
		defaultState := filepath.Join(dir, ".local", "state", "chat-with-cli")
		if env := os.Getenv("XDG_STATE_HOME"); env != "" {
			defaultState = filepath.Join(env, "chat-with-cli")
		}
		stateDir := values.String(defaultState, "agent.state_dir")
		s.auditLogs = readAuditLines(stateDir, 100)
		return snapshotMsg(s)
	}
}

func refreshCmd() tea.Cmd {
	return tea.Tick(time.Second, func(time.Time) tea.Msg { return tickMsg{} })
}

// Keep one in-flight poll; discard results that predate a service command.
func (m *Model) refresh() tea.Cmd {
	if m.reading {
		return nil
	}
	m.reading = true
	epoch := m.epoch
	read := readSnapshot(m.configPath, m.path)
	return func() tea.Msg {
		s := read().(snapshotMsg)
		s.epoch = epoch
		return s
	}
}

func (m *Model) refreshAfterCommand() tea.Cmd {
	m.epoch++
	m.reading = false
	m.checkingAgent = true
	return m.refresh()
}

func (m *Model) Init() tea.Cmd {
	return tea.Batch(m.refresh(), refreshCmd())
}

func (m *Model) agentRunning() bool {
	return m.data.agentProcess || m.data.service.Active
}

func (m *Model) configured() bool {
	return m.data.config != nil && m.data.config.String("", "agent.identity") != ""
}

func (m *Model) busy() bool {
	return m.startingAgent || m.stoppingAgent || m.checkingAgent || !m.initialized
}

func (m *Model) canStop() bool {
	s := m.data.service
	return !m.busy() && s.Ready && s.Active && s.Instance != ""
}

// Enter and a click on the same dashboard control use the same guarded action.
func (m *Model) dashboardAction() (key, label string) {
	switch {
	case m.startingAgent:
		return "", "Starting Agent..."
	case m.stoppingAgent:
		return "", "Stopping Agent..."
	case !m.initialized || m.checkingAgent:
		return "", "Checking workstation..."
	case m.confirmStop != "":
		return "", "Stop Agent?  y Confirm   any other key Cancel"
	case m.canStop():
		return "stop", "Enter  Stop background Agent"
	case m.agentRunning():
		return "l", "Enter  View logs (not managed here)"
	case !m.configured():
		return "o", "Enter  Set up this workstation"
	case !m.data.service.Ready:
		return "", "Agent controls unavailable   r Refresh"
	default:
		return "c", "Enter  Start background Agent"
	}
}

const dashboardButtonRow = 5

func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch v := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = v.Width, v.Height
		m.addInput.SetWidth(max(8, m.width-8))
		m.addInput.SetCursor(m.addInput.Position())
	case snapshotMsg:
		if v.epoch != m.epoch {
			return m, nil
		}
		m.reading, m.checkingAgent = false, false
		if m.confirmStop != "" && (!v.service.Ready || !v.service.Active || v.service.Instance != m.confirmStop) {
			m.confirmStop = ""
			m.notice = "Agent changed. Stop canceled."
		}
		if !m.initialized {
			// Foreground Agents cannot be retroactively attached to the
			// journal; show their existing local audit events by default.
			if v.agentProcess {
				m.logMode = 1
			}
			m.initialized = true
		}
		if !m.follow {
			v.logs = m.data.logs
			v.auditLogs = m.data.auditLogs
		}
		m.data = snapshot(v)
		if m.cursor >= len(mcpgateway.ServerIDs(m.data.registry)) {
			m.cursor = max(0, len(m.data.registry.Servers)-1)
		}
	case tickMsg:
		return m, tea.Batch(m.refresh(), refreshCmd())
	case managedAuthorizationMsg:
		if !m.startingAgent {
			return m, nil
		}
		if v.err != nil {
			m.startingAgent = false
			m.notice = "Sign-in failed. c Retry   m Manual login   o Settings"
			return m, m.refresh()
		}
		m.notice = "Starting managed Agent in background..."
		return m, func() tea.Msg {
			return commandDoneMsg{action: "Managed Agent start", err: startManagedAgent(v.binary, m.configPath)}
		}
	case commandDoneMsg:
		if v.action == "Managed Agent stop" {
			m.stoppingAgent = false
		}
		if v.action == "Managed Agent start" {
			m.startingAgent = false
			if v.err == nil {
				m.logMode = 0
			}
		}
		if v.action == "Workstation setup" {
			if v.err != nil {
				m.notice = "Setup failed. Press o to retry."
			} else {
				m.notice = "Settings saved. No Agent was started by setup."
			}
		} else if v.err != nil {
			m.notice = v.action + ": " + v.err.Error()
		} else if v.action == "Managed Agent start" {
			m.notice = "Managed Agent launch requested; open Logs to verify authentication and connection."
		} else if v.action == "Managed Agent stop" {
			m.notice = "Managed Agent stopped. Login startup settings are unchanged."
		} else {
			m.notice = v.action + " finished"
		}
		return m, m.refreshAfterCommand()
	case tea.KeyPressMsg:
		key := v.String()
		if m.input {
			switch key {
			case "esc":
				m.input = false
				m.addInput.Blur()
				m.addInput.Reset()
				m.notice = "Add canceled"
			case "enter":
				m.addServer()
			default:
				var cmd tea.Cmd
				m.addInput, cmd = m.addInput.Update(v)
				return m, cmd
			}
			return m, nil
		}
		if m.confirmStop != "" {
			instance := m.confirmStop
			m.confirmStop = ""
			if (key != "y" && key != "Y") || !m.canStop() || instance != m.data.service.Instance {
				m.notice = "Agent stop canceled."
				return m, nil
			}
			m.stoppingAgent = true
			m.notice = "Stopping managed Agent..."
			path := m.configPath
			return m, func() tea.Msg {
				return commandDoneMsg{action: "Managed Agent stop", err: stopManagedAgent(path, instance)}
			}
		}
		if m.confirmServiceStart {
			m.confirmServiceStart = false
			if key == "y" || key == "Y" {
				return m.Update(tea.KeyPressMsg(tea.Key{Code: 'c', Text: "c"}))
			}
			m.notice = "Service start canceled"
			return m, nil
		}
		if m.confirmDelete {
			switch key {
			case "y", "Y":
				m.changeSelected("remove")
			default:
				m.notice = "Deletion canceled"
			}
			m.confirmDelete = false
			return m, m.refresh()
		}
		if key == "enter" && m.page == 0 {
			key, _ = m.dashboardAction()
		}
		switch key {
		case "ctrl+c", "q":
			return m, tea.Quit
		case "tab", "right":
			m.page = (m.page + 1) % len(pages)
			m.cursor = 0
		case "shift+tab", "left":
			m.page = (m.page + len(pages) - 1) % len(pages)
			m.cursor = 0
		case "1", "2", "3", "4", "5":
			m.page = int(key[0] - '1')
			m.cursor = 0
		case "up", "k":
			if m.page == 1 && m.cursor > 0 {
				m.cursor--
			}
		case "down", "j":
			if m.page == 1 && m.cursor+1 < len(m.data.registry.Servers) {
				m.cursor++
			}
		case "a":
			if m.page == 1 {
				m.input = true
				m.addInput.Reset()
				m.notice = ""
				return m, m.addInput.Focus()
			}
		case "e":
			if m.page == 1 {
				m.changeSelected("enable")
			}
		case "x":
			if m.page == 1 {
				m.changeSelected("expose")
			}
		case "d":
			if m.page == 1 && len(m.data.registry.Servers) > 0 {
				m.confirmDelete = true
			}
		case "stop":
			if m.page == 0 && m.canStop() {
				m.confirmStop = m.data.service.Instance
				m.notice = "Stopping disconnects active sessions. Login startup settings stay unchanged."
			}
		case "c", "C", "m":
			if m.agentRunning() {
				m.notice = "An Agent is already running. See Logs -> g for recent tool calls."
				return m, nil
			}
			if m.busy() || !m.data.service.Ready {
				m.notice = "Wait for Agent status or press r to refresh."
				return m, nil
			}
			if !m.configured() {
				m.notice = "Press o to configure this workstation first."
				return m, nil
			}
			binary, err := os.Executable()
			if err != nil {
				m.notice = err.Error()
				return m, nil
			}
			m.startingAgent = true
			m.notice = "Checking OAuth authorization..."
			args := []string{"login", "--ensure", "--config", m.configPath}
			if key == "m" {
				args = append(args, "--manual-oauth")
			}
			return m, tea.ExecProcess(exec.Command(binary, args...), func(err error) tea.Msg {
				return managedAuthorizationMsg{err: err, binary: binary}
			})
		case "o":
			if m.busy() {
				m.notice = "Wait for Agent status before editing settings."
				return m, nil
			}
			binary, err := os.Executable()
			if err != nil {
				m.notice = err.Error()
				return m, nil
			}
			setup := exec.Command(binary, "agent", "setup", "--interactive", "--config", m.configPath)
			return m, tea.ExecProcess(setup, func(err error) tea.Msg {
				return commandDoneMsg{action: "Workstation setup", err: err}
			})
		case "s":
			if nativeAgentBackend {
				m.notice = "No systemd on this platform; use c to start the managed Agent."
				return m, nil
			}
			if !m.data.service.Installed {
				m.notice = "Systemd user service is not installed; press o for setup."
				return m, nil
			}
			if m.agentRunning() {
				m.notice = "An Agent/CLI process is already active."
				return m, nil
			}
			if m.busy() || !m.data.service.Ready {
				m.notice = "Wait for Agent status before starting the service."
				return m, nil
			}
			m.confirmServiceStart = true
		case "g":
			if m.page == 2 {
				m.logMode = 1 - m.logMode
			}
		case "f":
			if m.page == 2 {
				m.follow = !m.follow
				if m.follow {
					return m, m.refresh()
				}
			}
		case "l":
			m.page = 2
		case "r":
			return m, m.refresh()
		}
	case tea.PasteMsg:
		if m.input {
			var cmd tea.Cmd
			m.addInput, cmd = m.addInput.Update(v)
			return m, cmd
		}
	case tea.MouseClickMsg:
		if m.input && v.Button == tea.MouseLeft {
			m.moveAddInputCursor(v.X, v.Y)
		} else if m.page == 0 && v.Button == tea.MouseLeft && v.Y == dashboardButtonRow && !m.confirmServiceStart {
			key, label := m.dashboardAction()
			if key != "" && v.X >= 2 && v.X < 4+len(label) {
				return m.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
			}
		}
	default:
		// Forward cursor-blink and clipboard-result messages to Bubbles.
		if m.input {
			var cmd tea.Cmd
			m.addInput, cmd = m.addInput.Update(msg)
			return m, cmd
		}
	}
	return m, nil
}

// addInputY is the terminal row of the input, counting the server list and
// optional configuration error in the surrounding TUI layout.
func (m *Model) addInputY() int {
	y := 10 + max(1, len(m.data.registry.Servers))
	if m.data.err != nil {
		y++
	}
	return y
}

// moveAddInputCursor translates a mouse click in the visible input viewport
// into a rune position. Bubbles owns text editing and horizontal scrolling.
func (m *Model) moveAddInputCursor(x, y int) {
	const inputX = 4 // "  > " before the Bubbles field
	if y != m.addInputY() || x < inputX || x > inputX+m.addInput.Width() {
		return
	}
	value := []rune(m.addInput.Value())
	if len(value) == 0 {
		m.addInput.SetCursor(0)
		return
	}
	// The widget's internal viewport offset is private. Compare its rendered,
	// ANSI-stripped visible text against the value to recover the left edge.
	// Prefer occurrences containing the current cursor for repeated substrings.
	visible := []rune(ansi.Strip(m.addInput.View()))
	start, best, bestDistance := 0, -1, len(value)+1
	for candidate := 0; candidate < len(value); candidate++ {
		matched := 0
		for matched < len(visible) && candidate+matched < len(value) &&
			visible[matched] == value[candidate+matched] {
			matched++
		}
		distance := max(0, candidate-m.addInput.Position()) +
			max(0, m.addInput.Position()-(candidate+len(visible)))
		if matched > best || (matched == best && distance < bestDistance) ||
			(matched == best && distance == bestDistance && candidate > start) {
			start, best, bestDistance = candidate, matched, distance
		}
	}
	column := x - inputX
	position, displayX := start, 0
	for position < len(value) && displayX < column {
		w := runewidth.RuneWidth(value[position])
		if displayX+w > column {
			break
		}
		displayX += w
		position++
	}
	m.addInput.SetCursor(position)
}

func (m *Model) selected() (string, mcpgateway.ServerConfig, bool) {
	ids := mcpgateway.ServerIDs(m.data.registry)
	if m.cursor < 0 || m.cursor >= len(ids) {
		return "", mcpgateway.ServerConfig{}, false
	}
	id := ids[m.cursor]
	return id, m.data.registry.Servers[id], true
}

func (m *Model) changeSelected(action string) {
	id, cfg, ok := m.selected()
	if !ok {
		return
	}
	r, err := mcpgateway.Load(m.path)
	if err != nil {
		m.notice = err.Error()
		return
	}
	cfg, ok = r.Servers[id]
	if !ok {
		m.notice = "MCP entry changed; refresh"
		return
	}
	switch action {
	case "enable":
		cfg.Enabled = !cfg.Enabled
	case "expose":
		cfg.Expose = !cfg.Expose
	case "remove":
		delete(r.Servers, id)
	}
	if action != "remove" {
		r.Servers[id] = cfg
	}
	if err := mcpgateway.Save(m.path, r); err != nil {
		m.notice = err.Error()
		return
	}
	m.data.registry = r
	m.notice = "Updated " + id + " (" + action + "); Agent picks up changes on next gateway call"
}

func (m *Model) addServer() {
	// This quick-add intentionally only supports single-token arguments.
	// Complex JSON arrays and secrets can be managed in the registry file.
	parts := strings.Fields(m.addInput.Value())
	if len(parts) < 3 {
		m.notice = "Use: ID stdio COMMAND [ARGS...]  or  ID http URL"
		return
	}
	id := parts[0]
	r, err := mcpgateway.Load(m.path)
	if err != nil {
		m.notice = err.Error()
		return
	}
	if _, exists := r.Servers[id]; exists {
		m.notice = "Server ID already exists"
		return
	}
	cfg := mcpgateway.ServerConfig{Enabled: true, Expose: true}
	switch parts[1] {
	case "stdio":
		cfg.Transport, cfg.Command, cfg.Args = "stdio", parts[2], parts[3:]
	case "http":
		if len(parts) != 3 {
			m.notice = "HTTP requires one URL"
			return
		}
		cfg.Transport, cfg.URL = "streamable-http", parts[2]
	default:
		m.notice = "Transport must be stdio or http"
		return
	}
	r.Servers[id] = cfg
	if err := mcpgateway.Save(m.path, r); err != nil {
		m.notice = err.Error()
		return
	}
	m.data.registry = r
	m.notice = "Added " + id
	m.input = false
	m.addInput.Blur()
	m.addInput.Reset()
}

func truncate(s string, n int) string {
	r := []rune(s)
	if n < 4 {
		return ""
	}
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func (m *Model) View() tea.View {
	var b strings.Builder
	width := max(20, m.width)
	b.WriteString(ansi.Truncate("\x1b[1;36m CHAT WITH CLI \x1b[0m  Workstation Control Center", width, "") + "\n")
	b.WriteString(strings.Repeat("─", min(width, 110)) + "\n")
	var tabs strings.Builder
	for i, p := range pages {
		if i == m.page {
			fmt.Fprintf(&tabs, "\x1b[7m %d %s \x1b[0m", i+1, p)
		} else {
			fmt.Fprintf(&tabs, " %d %s ", i+1, p)
		}
	}
	b.WriteString(ansi.Truncate(tabs.String(), width, "") + "\n" + strings.Repeat("─", min(width, 110)) + "\n\n")
	if m.page == 0 {
		key, label := m.dashboardAction()
		if key != "" {
			fmt.Fprintf(&b, "  \x1b[7m %s \x1b[0m\n", label)
		} else {
			fmt.Fprintf(&b, "  %s\n", label)
		}
	}

	if m.data.err != nil {
		fmt.Fprintf(&b, "\x1b[31mConfiguration error: %v\x1b[0m\n", m.data.err)
	}
	switch m.page {
	case 0:
		fmt.Fprintf(&b, "  Agent service     %s\n", m.data.service.Label)
		if m.data.config != nil {
			fmt.Fprintf(&b, "  Relay             %s\n", m.data.config.String("(not configured)", "agent.relay_url"))
			fmt.Fprintf(&b, "  Device            %s\n", m.data.config.String("(not configured)", "agent.device"))
			fmt.Fprintf(&b, "  Capability        %s\n", m.data.config.String("read-only", "agent.profile"))
		}
		fmt.Fprintf(&b, "  Downstream MCPs   %d configured\n", len(m.data.registry.Servers))
		active := 0
		for _, cfg := range m.data.registry.Servers {
			if cfg.Enabled && cfg.Expose {
				active++
			}
		}
		fmt.Fprintf(&b, "  Gateway exposure  %d enabled\n\n", active)
		key, _ := m.dashboardAction()
		if key == "c" {
			b.WriteString("  m Manual sign-in + start   o Edit settings\n")
		} else if key == "l" || key == "stop" {
			b.WriteString("  o Edit settings for the next start\n")
		}
		b.WriteString("  Quitting the dashboard does not stop the Agent.\n")
	case 1:
		b.WriteString("  ID                      TRANSPORT          ENABLED  EXPOSED\n")
		ids := mcpgateway.ServerIDs(m.data.registry)
		if len(ids) == 0 {
			b.WriteString("  No downstream servers. Press a to add one.\n")
		}
		for i, id := range ids {
			cfg := m.data.registry.Servers[id]
			prefix := "  "
			if i == m.cursor {
				prefix = "> "
			}
			fmt.Fprintf(&b, "%s%-23s %-18s %-8t %t\n", prefix, truncate(id, 23), cfg.Transport, cfg.Enabled, cfg.Expose)
		}
		b.WriteString("\n  a Add   e Enable/disable   x Expose/hide   d Remove   j/k Select\n")
		if m.input {
			b.WriteString("\n  Add MCP: ID stdio COMMAND [ARGS...] | ID http URL\n  > " + m.addInput.View() + "\n  Enter Save   Esc Cancel   Arrows/Home/End Edit   Terminal Paste\n")
		}
		if m.confirmDelete {
			id, _, _ := m.selected()
			b.WriteString("\n  Delete " + id + "? Press y to confirm, any other key to cancel\n")
		}
	case 2:
		source := "Runtime (systemd journal)"
		if nativeAgentBackend {
			source = "Runtime (native Agent)"
		}
		lines := m.data.logs
		if m.logMode == 1 {
			source = "Tool audit (metadata only)"
			lines = m.data.auditLogs
		}
		followState := "LIVE"
		if !m.follow {
			followState = "PAUSED"
		}
		fmt.Fprintf(&b, "  %s — %s\n", source, followState)
		b.WriteString("  g Toggle runtime/audit   f Pause/resume refresh   r Refresh now\n\n")
		maxLines := max(4, m.height-12)
		if len(lines) > maxLines {
			lines = lines[len(lines)-maxLines:]
		}
		for _, line := range lines {
			fmt.Fprintf(&b, "  %s\n", truncate(sanitizeTerminalLog(line), width-5))
		}
	case 3:
		b.WriteString("  o Open workstation settings\n")
		b.WriteString("  Configuration: " + m.configPath + "\n")
		b.WriteString("  MCP registry: " + m.path + "\n")
		b.WriteString("  CLI alternative: cwc mcp list|add|enable|disable|remove\n")
		if nativeAgentBackend {
			b.WriteString("  Service management: native Agent backend (no systemd)\n")
		} else {
			b.WriteString("  Service management: systemctl --user status chat-with-cli-agent\n")
		}
	case 4:
		b.WriteString("  Tab / arrows  Change page         1-5   Jump to page\n")
		b.WriteString("  j / k         Select server       r     Refresh\n")
		b.WriteString("  q             Quit TUI only       Ctrl+C Quit\n")
		b.WriteString("  a / e / x / d Add / toggle / expose / delete MCP entry\n\n")
		b.WriteString("  Enter Set up / start / stop   o Workstation settings\n")
		b.WriteString("  c Start background Agent      m Manual sign-in + start\n")
		b.WriteString("  l Logs page, g Switch runtime/audit, f Pause/resume log refresh\n")
		if !nativeAgentBackend && m.data.service.Installed {
			b.WriteString("  s Start installed user service with confirmation\n")
		}
		b.WriteString("  Foreground process detection does NOT verify network connectivity.\n")
	}
	if m.confirmServiceStart {
		b.WriteString("\n  Start chat-with-cli-agent.service? Press y to confirm.\n")
	} else if m.notice != "" {
		b.WriteString("\n\x1b[33m  " + truncate(m.notice, width-4) + "\x1b[0m\n")
	}
	b.WriteString("\n" + strings.Repeat("─", min(width, 110)) + "\n")
	b.WriteString("  q Quit UI   Tab Navigate   l Logs   r Refresh   5 Help")
	view := tea.NewView(b.String())
	view.AltScreen = true
	if m.input || m.page == 0 {
		view.MouseMode = tea.MouseModeCellMotion
	}
	view.WindowTitle = "Chat With CLI"
	return view
}
