package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"github.com/ifloppy/chat-with-cli/internal/engine"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
)

type PrivateDesktopConfig struct{ OwnerID string }

type Client struct {
	HostDesktop      *HostDesktopConfig         // per-request approval on the signed, managed socket
	PrivateDesktop   *PrivateDesktopConfig      // dedicated one-shot, no MCP on this connection
	PrivateTerminal  *PrivateTerminalConfig     // explicit private project capability, never from a guest grant
	HostTerminal     *HostTerminalConfig        // separate owner-only local opt-in on this signed OAuth connection
	Workbench        protocol.WorkbenchHandlers // nil unless explicitly enrolled on this device
	Engine           *engine.Engine
	URL              string
	Device           string
	DeviceID         string
	Token            string
	TokenProvider    func(context.Context) (string, error)
	TokenRejected    func(context.Context) error
	AuthorizeRequest func(context.Context, protocol.Request) error
	OnToolCall       ToolCallObserver
	Identity         *deviceidentity.Identity
	DebugConnect     bool // Opt-in, redacted connection diagnostics; no sensitive values
}

// ToolCall contains the method name and raw arguments of an inbound MCP RPC.
// It is passed to the optional local CLI audit observer before authorization
// and execution. Observers must summarize/redact arguments rather than dumping
// payloads verbatim; results are never exposed here.
type ToolCall struct {
	Method string
	Args   json.RawMessage
}

// ToolCallObserver observes every valid inbound RPC, including calls that are
// subsequently denied by AuthorizeRequest.
type ToolCallObserver func(ToolCall)

const (
	agentReconnectInterval = 500 * time.Millisecond
	agentDialTimeout       = 5 * time.Second
	agentChallengeTimeout  = 5 * time.Second
)

// connectionDiagnostics is opt-in and deliberately never logs raw errors,
// URLs, HTTP bodies, OAuth credentials, device proof headers, or tokens.
// This keeps Android / Termux connection troubleshooting safe to share.
type connectionDiagnostics struct {
	enabled bool
	lastAt  map[string]time.Time
}

func (d *connectionDiagnostics) report(stage string, err error, resp *http.Response) {
	if !d.enabled {
		return
	}
	message := stage
	if resp != nil {
		message += fmt.Sprintf(" http=%d", resp.StatusCode)
	}
	if err != nil {
		var httpErr *ChallengeHTTPError
		var netErr net.Error
		switch {
		case errors.As(err, &httpErr):
			message += fmt.Sprintf(" challenge_http=%d", httpErr.StatusCode)
		case errors.Is(err, context.DeadlineExceeded):
			message += " timeout"
		case errors.As(err, &netErr):
			message += " network-error"
		default:
			message += fmt.Sprintf(" error-type=%T", err)
		}
	}
	if d.lastAt == nil {
		d.lastAt = make(map[string]time.Time)
	}
	if time.Since(d.lastAt[message]) < 10*time.Second {
		return
	}
	d.lastAt[message] = time.Now()
	log.Printf("Agent connection diagnostic: %s", message)
}

func waitForReconnect(ctx context.Context) error {
	timer := time.NewTimer(agentReconnectInterval)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (c *Client) Run(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if c.Engine == nil {
		return errors.New("engine is required")
	}
	if strings.TrimSpace(c.Device) == "" && strings.TrimSpace(c.DeviceID) == "" {
		return errors.New("device name or immutable device ID is required")
	}
	if c.Token == "" && c.TokenProvider == nil {
		return errors.New("agent OAuth token provider or legacy token is required")
	}
	if c.Identity != nil && strings.TrimSpace(c.DeviceID) != "" {
		canonicalID, ok := protocol.NormalizeDeviceID(c.DeviceID)
		if !ok || canonicalID != c.Identity.ID() {
			return errors.New("immutable device ID does not match the loaded Ed25519 device identity")
		}
	}
	endpoint, err := agentURLForRoute(c.URL, c.Device, c.DeviceID)
	if err != nil {
		return err
	}
	if c.PrivateDesktop != nil {
		return c.runPrivateDesktop(ctx, endpoint)
	}
	diagnostics := connectionDiagnostics{enabled: c.DebugConnect}
	diagnostics.report("connect-start", nil, nil)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		token := c.Token
		if c.TokenProvider != nil {
			token, err = c.TokenProvider(ctx)
			if err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				diagnostics.report("oauth-token", err, nil)
				// OAuth refresh/discovery can fail during a brief network or Relay
				// outage. Treat that as a reconnect condition instead of dropping
				// back to the interactive menu and requiring operator intervention.
				if err := waitForReconnect(ctx); err != nil {
					return err
				}
				continue
			}
		}
		err = nil
		header := http.Header{}
		header.Set("Authorization", "Bearer "+token)
		if c.Identity != nil {
			resource, proofErr := agentResourceForEndpoint(endpoint)
			if proofErr != nil {
				return proofErr
			}
			challenge, proofErr := fetchAgentChallenge(ctx, resource, token)
			if proofErr != nil {
				diagnostics.report("device-challenge", proofErr, nil)
				var statusErr *ChallengeHTTPError
				if errors.As(proofErr, &statusErr) {
					if statusErr.StatusCode == http.StatusUnauthorized && c.TokenProvider != nil && c.TokenRejected != nil {
						// Authentication was explicitly rejected, not merely lost in
						// transit. Stop work authorized by that credential family, then
						// discard it and retry with a fresh token.
						c.Engine.EndRemoteSession()
						if resetErr := c.TokenRejected(ctx); resetErr != nil {
							if ctx.Err() != nil {
								return ctx.Err()
							}
							if err := waitForReconnect(ctx); err != nil {
								return err
							}
						}
						continue
					}
					if statusErr.StatusCode == http.StatusGone {
						c.Engine.EndRemoteSession()
						return fmt.Errorf("obtain Agent device challenge: %w", proofErr)
					}
				}
				err = fmt.Errorf("obtain Agent device challenge: %w", proofErr)
			} else {
				proof, signErr := c.Identity.SignProof(resource, token, challenge)
				if signErr != nil {
					return fmt.Errorf("sign Agent device proof: %w", signErr)
				}
				header.Set(deviceidentity.HeaderChallenge, challenge)
				header.Set(deviceidentity.HeaderProof, proof)
				if c.HostDesktop != nil || c.HostTerminal != nil {
					header.Set(protocol.HostDesktopRequestHeader, "1")
				}
			}
		}
		if err == nil {
			dialCtx, cancelDial := context.WithTimeout(ctx, agentDialTimeout)
			conn, response, dialErr := websocket.Dial(dialCtx, endpoint, &websocket.DialOptions{HTTPHeader: header})
			cancelDial()
			diagnostics.report("websocket-handshake", dialErr, response)
			err = dialErr
			if err == nil {
				conn.SetReadLimit(32 << 20)
				err = c.serve(desktopLinkContext(ctx, response), conn, token)
				diagnostics.report("websocket-ended", err, nil)
				// A transport disconnect is not an authorization revocation. Detached
				// tasks intentionally survive so a reconnect can resume observing and
				// controlling them. Explicit credential rejection still fails closed.
				_ = conn.CloseNow()
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// Keep reconnect latency bounded and predictable. Do not exponentially
		// back off: this workstation client prefers rapid recovery over minimizing
		// reconnect traffic during an outage.
		if err := waitForReconnect(ctx); err != nil {
			return err
		}
	}
}

type ChallengeHTTPError struct {
	StatusCode int
}

func (e *ChallengeHTTPError) Error() string {
	return fmt.Sprintf("challenge endpoint returned HTTP %d", e.StatusCode)
}

func IsChallengeHTTPStatus(err error, status int) bool {
	var target *ChallengeHTTPError
	return errors.As(err, &target) && target.StatusCode == status
}

func fetchAgentChallenge(ctx context.Context, resource, token string) (string, error) {
	reqCtx, cancel := context.WithTimeout(ctx, agentChallengeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, strings.TrimRight(resource, "/")+"/challenge", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	client := &http.Client{Timeout: agentChallengeTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return "", &ChallengeHTTPError{StatusCode: resp.StatusCode}
	}
	var payload struct {
		Challenge string `json:"challenge"`
		ExpiresIn int    `json:"expires_in"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&payload); err != nil {
		return "", fmt.Errorf("decode challenge: %w", err)
	}
	if len(payload.Challenge) < 40 || len(payload.Challenge) > 256 || payload.ExpiresIn <= 0 || payload.ExpiresIn > 60 {
		return "", errors.New("Relay returned an invalid Agent challenge")
	}
	return payload.Challenge, nil
}

func agentResourceForEndpoint(endpoint string) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" {
		return "", errors.New("invalid Agent WebSocket endpoint")
	}
	switch strings.ToLower(u.Scheme) {
	case "wss":
		u.Scheme = "https"
	case "ws":
		u.Scheme = "http"
	default:
		return "", errors.New("Agent endpoint is not WebSocket")
	}
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

func agentURL(base, device string) (string, error) {
	return agentURLForRoute(base, device, "")
}

func agentURLForRoute(base, device, deviceID string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(base))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", errors.New("invalid relay URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("relay URL must be an origin without credentials, path, query, or fragment")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	loopback := host == "localhost" || host == "127.0.0.1" || host == "::1"
	switch u.Scheme {
	case "http":
		if !loopback {
			return "", errors.New("Agent WebSocket requires wss/https except for loopback testing")
		}
		u.Scheme = "ws"
	case "https":
		u.Scheme = "wss"
	case "ws", "wss":
		if u.Scheme == "ws" && !loopback {
			return "", errors.New("Agent WebSocket requires wss except for loopback testing")
		}
	default:
		return "", fmt.Errorf("unsupported relay scheme %q", u.Scheme)
	}
	route := strings.TrimSpace(device)
	if strings.TrimSpace(deviceID) != "" {
		canonicalID, ok := protocol.NormalizeDeviceID(deviceID)
		if !ok {
			return "", errors.New("invalid immutable device ID")
		}
		route = "id/" + canonicalID
	} else if !protocol.ValidDeviceName(route) {
		return "", errors.New("invalid device name")
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/agent/" + route
	u.RawQuery = ""
	return u.String(), nil
}

func (c *Client) serve(parent context.Context, conn *websocket.Conn, socketToken string) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	owner := c.ownerShellSocket(socketToken)
	if owner != nil && owner.host != nil {
		owner.connection, _ = ctx.Value(desktopLinkKey{}).(string)
		if owner.connection == "" {
			owner = nil
		}
	}
	ctx = c.hostDesktopLink(ctx, socketToken, owner)
	if c.enrolledOAuthDevice() && c.AuthorizeRequest == nil {
		ctx = c.Engine.BrowserUploadContext(ctx)
	}
	workbenchCtx := ctx
	if len(c.Workbench) > 0 {
		var stop context.CancelFunc
		workbenchCtx, stop = c.Engine.WorkbenchContext(ctx)
		defer stop()
	}
	var writeMu sync.Mutex
	sem := make(chan struct{}, 32)
	var batches sync.Map // request ID to context.CancelFunc

	if err := c.sendCapabilities(ctx, conn, owner != nil); err != nil {
		return err
	}

	for {
		_, data, err := conn.Read(ctx)
		if err != nil {
			return err
		}
		var request protocol.Request
		if err := json.Unmarshal(data, &request); err != nil || request.ID == "" || request.Method == "" {
			continue
		}
		if request.Method == protocol.MethodRPCCancel {
			if owner != nil && owner.host != nil && strings.HasPrefix(request.ID, protocol.HostShellCancelPrefix) {
				owner.abortHost(strings.TrimPrefix(request.ID, protocol.HostShellCancelPrefix))
				continue
			}
			if authority := currentDesktopLink(ctx); authority != nil && strings.HasPrefix(request.ID, protocol.HostDesktopCancelPrefix) {
				authority.abort(strings.TrimPrefix(request.ID, protocol.HostDesktopCancelPrefix))
				continue
			}
			if stop, ok := batches.Load(request.ID); ok {
				stop.(context.CancelFunc)()
			}
			continue
		}
		// The relay has the same 32-call ceiling. Keep reading cancellation
		// messages even while previously canceled workers are winding down.
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return ctx.Err()
		default:
			response, _ := json.Marshal(protocol.Response{ID: request.ID, Error: "agent call limit reached"})
			writeMu.Lock()
			err := conn.Write(ctx, websocket.MessageText, response)
			writeMu.Unlock()
			if err != nil {
				return err
			}
			continue
		}
		callCtx := ctx
		if (request.Method == protocol.OwnerShellMethod || request.Method == protocol.HostShellMethod) && owner != nil && request.Method == owner.purpose {
			callCtx = context.WithValue(ctx, ownerSocketKey{}, owner)
		}
		if protocol.WorkbenchMethod(request.Method).Valid() {
			callCtx = workbenchCtx
		}
		cleanup := func() {}
		if request.Method == "computer_actions" || request.Method == protocol.MethodAndroidClipboard || protocol.BrowserDeviceFeature(request.Method) != "" {
			var stop context.CancelFunc
			callCtx, stop = context.WithCancel(ctx)
			if _, duplicate := batches.LoadOrStore(request.ID, stop); duplicate {
				stop()
				<-sem
				continue
			}
			cleanup = func() {
				stop()
				batches.Delete(request.ID)
			}
		}
		go func(request protocol.Request) {
			defer func() { <-sem }()
			defer cleanup()
			response := c.handle(callCtx, request)
			encoded, err := json.Marshal(response)
			if err != nil {
				return
			}
			writeMu.Lock()
			_ = conn.Write(ctx, websocket.MessageText, encoded)
			writeMu.Unlock()
		}(request)
	}
}

func gatewayFeatures(eng *engine.Engine) []string {
	if eng != nil && eng.GatewayAvailable() {
		features := []string{"mcp_gateway_v1"}
		if eng.MCPManagementAvailable() {
			features = append(features, "mcp_management_v1")
		}
		return features
	}
	return nil
}

func (c *Client) sendCapabilities(ctx context.Context, conn *websocket.Conn, privateTerminal bool) error {
	cfg := c.Engine.Config()
	features := append(gatewayFeatures(c.Engine), protocol.FeatureRPCCancel, "fs_read_image_v1")
	if c.Identity != nil && c.DeviceID == c.Identity.ID() {
		for _, method := range []protocol.WorkbenchMethod{protocol.WorkbenchTerminal, protocol.WorkbenchDesktop} {
			if c.Workbench[method] != nil {
				features = append(features, string(method))
			}
		}
	}
	if currentDesktopLink(ctx) != nil {
		features = append(features, protocol.HostDesktopMethod)
	}
	if privateTerminal {
		if c.HostTerminal != nil {
			features = append(features, protocol.HostShellMethod)
		} else {
			features = append(features, protocol.OwnerShellMethod)
		}
	}
	if c.enrolledOAuthDevice() && c.AuthorizeRequest == nil {
		if c.Engine.BrowserResourcesAvailable() {
			features = append(features, protocol.FeatureBrowserResources)
		}
		if c.Engine.BrowserFilesAvailable() {
			features = append(features, protocol.FeatureBrowserFiles)
		}
		if c.Engine.BrowserUploadsAvailable() {
			features = append(features, protocol.FeatureBrowserUpload)
		}
	}
	if c.enrolledOAuthDevice() && c.Engine.AndroidClipboardAvailable() {
		features = append(features, protocol.FeatureAndroidClipboard)
	}
	if c.Engine.AndroidComputerUse() {
		features = append(features, "android_computer_use_v1")
	}
	capabilities, err := json.Marshal(protocol.AgentCapabilities{
		FilesystemRead:    len(cfg.Roots) > 0,
		FilesystemWrite:   cfg.AllowFileWrite,
		Exec:              cfg.AllowExec,
		ExecSandbox:       cfg.ExecSandbox,
		ScreenRead:        cfg.AllowScreen,
		AccessibilityRead: cfg.AllowAccessibility,
		ComputerInput:     cfg.AllowComputerControl,
		MaxActiveTasks:    cfg.MaxActiveTasks,
		Features:          features,
	})
	if err != nil {
		return err
	}
	message, err := json.Marshal(protocol.Request{ID: protocol.NewID(), Method: "agent_hello", Args: capabilities})
	if err != nil {
		return err
	}
	return conn.Write(ctx, websocket.MessageText, message)
}

func (c *Client) enrolledOAuthDevice() bool {
	return c.Identity != nil && c.DeviceID == c.Identity.ID() && c.TokenProvider != nil && c.Token == ""
}

func (c *Client) handle(ctx context.Context, request protocol.Request) protocol.Response {
	if request.Method == protocol.HostDesktopMethod {
		if authority := currentDesktopLink(ctx); authority != nil {
			return authority.dispatch(request)
		}
		return protocol.Response{ID: request.ID, Error: "owner desktop unavailable"}
	}
	if c.HostDesktop != nil {
		if !c.HostDesktop.gate.TryRLock() {
			return protocol.Response{ID: request.ID, Error: "desktop in use; finish local approval or end browser control first"}
		}
		defer c.HostDesktop.gate.RUnlock()
	}
	if c.PrivateDesktop != nil || request.Method == protocol.OwnerDesktopMethod {
		return protocol.Response{ID: request.ID, Error: "private desktop requires a separate socket"}
	}
	if request.Method == protocol.OwnerShellMethod || request.Method == protocol.HostShellMethod {
		return c.handleOwnerShell(ctx, request)
	}
	if method := protocol.WorkbenchMethod(request.Method); method.Valid() {
		return c.handleWorkbench(ctx, method, request)
	}
	browser := protocol.BrowserDeviceFeature(request.Method) != ""
	if browser && (!c.enrolledOAuthDevice() || c.AuthorizeRequest != nil) {
		return protocol.Response{ID: request.ID, Error: "browser device tools unavailable in this Agent mode"}
	}
	if c.OnToolCall != nil {
		args := request.Args
		if request.Method == protocol.MethodAndroidClipboard || browser {
			args = nil // clipboard payload and private browser paths never reach audit hooks
		}
		c.OnToolCall(ToolCall{Method: request.Method, Args: args})
	}
	if c.AuthorizeRequest != nil {
		metadata := request
		if request.Method == protocol.MethodAndroidClipboard {
			metadata.Args = nil
		}
		if err := c.AuthorizeRequest(ctx, metadata); err != nil {
			return protocol.Response{ID: request.ID, Error: err.Error()}
		}
	}
	if request.Method == protocol.MethodAndroidClipboard && !c.enrolledOAuthDevice() {
		return protocol.Response{ID: request.ID, Error: "Android clipboard requires an enrolled OAuth Agent"}
	}
	value, err := c.Engine.Invoke(ctx, request.Method, request.Args)
	if err != nil {
		return protocol.Response{ID: request.ID, Error: err.Error()}
	}
	data, err := json.Marshal(value)
	if err != nil {
		return protocol.Response{ID: request.ID, Error: err.Error()}
	}
	return protocol.Response{ID: request.ID, Result: data}
}
