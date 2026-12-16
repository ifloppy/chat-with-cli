package relay

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/ifloppy/chat-with-cli/internal/authzctx"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
)

type Broker struct {
	mu              sync.RWMutex
	peers           map[string]*peer
	callSlots       chan struct{}
	maxConnections  int
	authMu          sync.RWMutex
	authorizer      func(device, credentialHash string) bool
	callGuard       func(context.Context, string, string) (context.Context, func(), error)
	trafficMu       sync.RWMutex
	trafficObserver func(device string, bytes int64)
}

const (
	maxRPCTime                = 2 * time.Minute
	agentRevalidationInterval = 250 * time.Millisecond
)

type peer struct {
	desktop        bool
	hostGrant      string // guarded by Broker.mu; never displace a managed peer during local approval/control
	hostUntil      int64
	hostCanceled   protocol.DesktopCancellations
	connectionID   string
	device         string
	broker         *Broker
	conn           *websocket.Conn
	writeMu        sync.Mutex
	pendingMu      sync.Mutex
	pending        map[string]chan protocol.Response
	done           chan struct{}
	doneOnce       sync.Once
	stateMu        sync.RWMutex
	connectedAt    time.Time
	lastSeen       time.Time
	capabilities   protocol.AgentCapabilities
	credentialHash string
	closeReason    string
}

type RemoteCaller struct {
	Broker *Broker
	Device string
}

func NewBroker() *Broker {
	return &Broker{peers: make(map[string]*peer), callSlots: make(chan struct{}, 32), maxConnections: 64}
}

// SetAgentConnectionAuthorizer installs a callback used before accepting an
// Agent connection and before every brokered RPC. The callback receives only a
// SHA-256 fingerprint of the bearer token, never the raw token. Rechecking at
// call time makes OAuth revoke, device disable, and the Relay kill switch take
// effect for already-established WebSockets as well as new connections.
func (b *Broker) SetAgentConnectionAuthorizer(authorizer func(device, credentialHash string) bool) {
	b.authMu.Lock()
	b.authorizer = authorizer
	b.authMu.Unlock()
}

// SetCallGuard installs Relay policy enforcement before device RPC dispatch.
func (b *Broker) SetCallGuard(guard func(context.Context, string, string) (context.Context, func(), error)) {
	b.authMu.Lock()
	b.callGuard = guard
	b.authMu.Unlock()
}

// SetTrafficObserver installs an optional callback for WebSocket payloads
// forwarded through the broker. The callback is deliberately expressed in
// payload bytes, rather than transport framing bytes, so the OAuth server can
// meter the same user-visible request/response traffic as its HTTP handler.
func (b *Broker) SetTrafficObserver(observer func(device string, bytes int64)) {
	b.trafficMu.Lock()
	b.trafficObserver = observer
	b.trafficMu.Unlock()
}

func (b *Broker) recordTraffic(device string, bytes int64) {
	if bytes <= 0 {
		return
	}
	b.trafficMu.RLock()
	observer := b.trafficObserver
	b.trafficMu.RUnlock()
	if observer != nil {
		observer(device, bytes)
	}
}

func (b *Broker) peerAuthorized(p *peer) bool {
	b.authMu.RLock()
	authorizer := b.authorizer
	b.authMu.RUnlock()
	return authorizer == nil || authorizer(p.device, p.credentialHash)
}

func (c RemoteCaller) Call(ctx context.Context, method string, raw json.RawMessage) (json.RawMessage, error) {
	return c.Broker.Call(ctx, c.Device, method, raw)
}

// GatewayAvailable reports the currently negotiated feature set, not the
// Relay binary version. Legacy agents have no feature list and fail closed.
func (c RemoteCaller) GatewayAvailable() bool {
	return c.Broker != nil && c.Broker.DeviceSupportsGateway(c.Device)
}

func (c RemoteCaller) AndroidClipboardAvailable() bool {
	return c.Broker != nil && strings.HasPrefix(c.Device, "id/") && c.Broker.DeviceSupportsFeature(c.Device, protocol.FeatureAndroidClipboard)
}

func (c RemoteCaller) MCPManagementAvailable() bool {
	return c.Broker != nil && c.Broker.DeviceSupportsFeature(c.Device, "mcp_management_v1")
}

func (b *Broker) DeviceSupportsGateway(device string) bool {
	return b.DeviceSupportsFeature(device, "mcp_gateway_v1")
}

func (b *Broker) DeviceSupportsFeature(device, feature string) bool {
	b.mu.RLock()
	p := b.peers[device]
	b.mu.RUnlock()
	if p == nil {
		return false
	}
	p.stateMu.RLock()
	supported := slices.Contains(p.capabilities.Features, feature)
	p.stateMu.RUnlock()
	return supported
}

func (b *Broker) Call(ctx context.Context, device, method string, raw json.RawMessage) (json.RawMessage, error) {
	if protocol.BrowserDeviceFeature(method) != "" || protocol.WorkbenchMethod(method).Valid() || method == protocol.OwnerShellMethod || method == protocol.HostShellMethod || method == protocol.OwnerDesktopMethod || method == protocol.HostDesktopMethod {
		return nil, errors.New("workbench methods are not MCP tools")
	}
	return b.call(ctx, device, method, raw, "")
}

// BrowserDeviceCall is internal to the signed-in owner page, not MCP.
func (b *Broker) BrowserDeviceCall(ctx context.Context, route, method string, raw json.RawMessage) (json.RawMessage, error) {
	limit := 4096
	if method == protocol.MethodBrowserUpload {
		limit = protocol.MaxBrowserUploadRPCBytes
	}
	if ctx == nil || protocol.BrowserDeviceFeature(method) == "" || !strings.HasPrefix(route, "id/") ||
		!protocol.ValidDeviceID(strings.TrimPrefix(route, "id/")) || len(raw) > limit {
		return nil, errors.New("invalid browser device request")
	}
	return b.call(ctx, route, method, raw, "")
}

// OwnerShellCall requires the exact authenticated peer and a typed,
// bounded envelope. The guard separately authenticates the private browser
// and accounts for quota and exclusive control before each transfer.
func (b *Broker) OwnerShellCall(ctx context.Context, frame protocol.OwnerShellFrame) (protocol.OwnerShellReply, error) {
	var reply protocol.OwnerShellReply
	denied := errors.New("private terminal unavailable")
	if ctx == nil || !frame.Valid() || !strings.HasPrefix(frame.Scope.Route, "id/") {
		return reply, denied
	}
	payload, err := json.Marshal(frame)
	if err != nil || len(payload) > protocol.MaxOwnerShellFrame {
		return reply, denied
	}
	raw, err := b.call(ctx, frame.Scope.Route, frame.Scope.Purpose, payload, frame.Scope.ConnectionID)
	if err != nil || len(raw) > protocol.MaxOwnerShellFrame || json.Unmarshal(raw, &reply) != nil ||
		(frame.Op == protocol.ShellConsent) != (reply.Proof != nil) || len(reply.Data) > 8192 ||
		(frame.Op != protocol.ShellRead && len(reply.Data) != 0) {
		return protocol.OwnerShellReply{}, denied
	}
	return reply, nil
}

// WorkbenchCall is distinct from the MCP path. Require a live authenticated
// peer, policy guard and the exact generation authorized by the browser grant.
func (b *Broker) WorkbenchCall(ctx context.Context, device, connectionID string, method protocol.WorkbenchMethod, raw json.RawMessage) (json.RawMessage, error) {
	if ctx == nil || connectionID == "" || !method.Valid() || !strings.HasPrefix(device, "id/") ||
		len(raw) > protocol.MaxWorkbenchFrame+4096 || !json.Valid(raw) {
		return nil, errors.New("invalid workbench request")
	}
	return b.call(ctx, device, string(method), raw, connectionID)
}

func (b *Broker) call(ctx context.Context, device, method string, raw json.RawMessage, connectionID string) (json.RawMessage, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rpcCtx, cancel := context.WithTimeout(ctx, maxRPCTime)
	defer cancel()
	b.mu.RLock()
	p := b.peers[device]
	b.mu.RUnlock()
	if p == nil {
		return nil, fmt.Errorf("device %q is offline", device)
	}
	if p.desktop != (method == protocol.OwnerDesktopMethod) {
		return nil, errors.New("private desktop reserves this device connection")
	}
	if strings.HasPrefix(method, "mcp_") && !b.DeviceSupportsGateway(device) {
		return nil, errors.New("this Agent does not advertise MCP gateway support; upgrade the workstation Agent and refresh MCP tools")
	}
	var requiredFeature string
	if connectionID != "" {
		if connectionID != p.connectionID {
			return nil, errors.New("workbench connection changed")
		}
		requiredFeature = method
	}
	switch method {
	case "mcp_server_manage":
		requiredFeature = "mcp_management_v1"
	case "fs_read_image":
		requiredFeature = "fs_read_image_v1"
	case protocol.MethodAndroidClipboard:
		requiredFeature = protocol.FeatureAndroidClipboard
	case "computer_touch", "computer_launch", "computer_actions":
		requiredFeature = "android_computer_use_v1"
	}
	if browserFeature := protocol.BrowserDeviceFeature(method); browserFeature != "" {
		requiredFeature = browserFeature
	}
	if requiredFeature != "" {
		p.stateMu.RLock()
		supported := slices.Contains(p.capabilities.Features, requiredFeature)
		p.stateMu.RUnlock()
		if !supported {
			return nil, fmt.Errorf("this Agent does not advertise %s support; upgrade the Agent or select a supported device", requiredFeature)
		}
	}
	if !authzctx.Allowed(rpcCtx) {
		return nil, errors.New("caller authorization revoked")
	}
	if !b.peerAuthorized(p) {
		p.close("authorization revoked")
		return nil, errors.New("agent authorization revoked")
	}
	select {
	case b.callSlots <- struct{}{}:
		defer func() { <-b.callSlots }()
	case <-rpcCtx.Done():
		return nil, rpcCtx.Err()
	}

	b.authMu.RLock()
	guard, authenticated := b.callGuard, b.authorizer != nil
	b.authMu.RUnlock()
	if method == protocol.MethodAndroidClipboard && (guard == nil || !authenticated || !strings.HasPrefix(device, "id/") || !protocol.ValidDeviceID(strings.TrimPrefix(device, "id/"))) {
		return nil, errors.New("Android clipboard requires an authenticated owner and enrolled device")
	}
	if (connectionID != "" || protocol.BrowserDeviceFeature(method) != "") && (guard == nil || !authenticated) {
		return nil, errors.New("workbench requires device authorization")
	}
	if guard != nil {
		var finish func()
		var err error
		rpcCtx, finish, err = guard(rpcCtx, device, method)
		if err != nil {
			return nil, err
		}
		defer finish()
	}
	id := protocol.NewID()
	ch := make(chan protocol.Response, 1)
	p.pendingMu.Lock()
	p.pending[id] = ch
	p.pendingMu.Unlock()
	defer func() {
		p.pendingMu.Lock()
		delete(p.pending, id)
		p.pendingMu.Unlock()
	}()

	request := protocol.Request{ID: id, Method: method, Args: raw}
	if !authzctx.Allowed(rpcCtx) {
		return nil, errors.New("caller authorization revoked")
	}
	if err := p.writeJSON(rpcCtx, request); err != nil {
		return nil, err
	}
	cancelBatch := func() {
		if method != "computer_actions" && method != protocol.MethodAndroidClipboard && protocol.BrowserDeviceFeature(method) == "" {
			return
		}
		p.stateMu.RLock()
		supported := slices.Contains(p.capabilities.Features, protocol.FeatureRPCCancel)
		p.stateMu.RUnlock()
		if supported {
			cancelCtx, stop := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer stop()
			_ = p.writeJSON(cancelCtx, protocol.Request{ID: id, Method: protocol.MethodRPCCancel})
		}
	}
	revalidate := time.NewTicker(agentRevalidationInterval)
	defer revalidate.Stop()
	for {
		select {
		case response := <-ch:
			if !authzctx.Allowed(rpcCtx) {
				return nil, errors.New("caller authorization revoked")
			}
			if response.Error != "" {
				return nil, errors.New(response.Error)
			}
			return response.Result, nil
		case <-revalidate.C:
			if !authzctx.Allowed(rpcCtx) {
				cancelBatch()
				return nil, errors.New("caller authorization revoked")
			}
			if !b.peerAuthorized(p) {
				p.close("authorization revoked")
				return nil, errors.New("agent authorization revoked")
			}
		case <-p.done:
			p.stateMu.RLock()
			reason := p.closeReason
			p.stateMu.RUnlock()
			if reason == "authorization revoked" {
				return nil, errors.New("agent authorization revoked")
			}
			return nil, errors.New("device disconnected")
		case <-rpcCtx.Done():
			cancelBatch()
			return nil, rpcCtx.Err()
		}
	}
}

func (p *peer) writeJSON(ctx context.Context, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	if err := p.conn.Write(ctx, websocket.MessageText, data); err != nil {
		return err
	}
	if p.broker != nil {
		p.broker.recordTraffic(p.device, int64(len(data)))
	}
	return nil
}

func (p *peer) readLoop(onClose func()) {
	defer func() {
		p.doneOnce.Do(func() { close(p.done) })
		onClose()
	}()
	for {
		_, data, err := p.conn.Read(context.Background())
		if err != nil {
			return
		}
		p.stateMu.Lock()
		p.lastSeen = time.Now()
		p.stateMu.Unlock()
		var request protocol.Request
		if len(data) <= 64<<10 && json.Unmarshal(data, &request) == nil && request.ID != "" && request.Method == "agent_hello" {
			var capabilities protocol.AgentCapabilities
			if json.Unmarshal(request.Args, &capabilities) == nil {
				p.stateMu.Lock()
				p.capabilities = capabilities
				p.stateMu.Unlock()
			}
			continue
		}
		if p.broker != nil {
			p.broker.recordTraffic(p.device, int64(len(data)))
		}
		var response protocol.Response
		if json.Unmarshal(data, &response) != nil || response.ID == "" {
			continue
		}
		p.pendingMu.Lock()
		ch := p.pending[response.ID]
		p.pendingMu.Unlock()
		if ch != nil {
			select {
			case ch <- response:
			default:
			}
		}
	}
}

func (p *peer) close(reason string) {
	p.doneOnce.Do(func() {
		p.stateMu.Lock()
		p.closeReason = reason
		p.stateMu.Unlock()
		close(p.done)
	})
	// A revoked/replaced peer must not make the HTTP/RPC path wait for a
	// close-handshake from an unresponsive client.
	_ = p.conn.CloseNow()
}

func (b *Broker) watchPeerAuthorization(p *peer) {
	ticker := time.NewTicker(agentRevalidationInterval)
	defer ticker.Stop()
	for {
		select {
		case <-p.done:
			return
		case <-ticker.C:
			if !b.peerAuthorized(p) {
				p.close("authorization revoked")
				return
			}
		}
	}
}

func (b *Broker) AgentHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		device := deviceRoute(r)
		if device == "" {
			http.Error(w, "invalid device", http.StatusBadRequest)
			return
		}
		if r.URL.Query().Get("probe") == "1" {
			b.mu.RLock()
			peer := b.peers[device]
			b.mu.RUnlock()
			if peer == nil {
				http.Error(w, "device offline", http.StatusServiceUnavailable)
				return
			}
			if !b.peerAuthorized(peer) {
				peer.close("authorization revoked")
				http.Error(w, "agent authorization revoked", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		b.acceptAgent(w, r, device)
	}
}

func deviceRoute(r *http.Request) string {
	if device := strings.TrimSpace(r.PathValue("device")); protocol.ValidDeviceName(device) {
		return device
	}
	if id, ok := protocol.NormalizeDeviceID(r.PathValue("id")); ok {
		return "id/" + id
	}
	return ""
}

func (b *Broker) LegacyAgentHandler(agentToken string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !validBearer(r, agentToken) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		device := strings.TrimSpace(r.URL.Query().Get("device"))
		if !protocol.ValidDeviceName(device) {
			http.Error(w, "invalid device", http.StatusBadRequest)
			return
		}
		b.acceptAgent(w, r, device)
	}
}

func (b *Broker) acceptAgent(w http.ResponseWriter, r *http.Request, device string) {
	b.acceptPeer(w, r, device, false)
}
func (b *Broker) acceptPeer(w http.ResponseWriter, r *http.Request, device string, desktop bool) {
	b.mu.RLock()
	prior, replacing := b.peers[device]
	reserved := replacing && (desktop || prior.desktop || prior.hostUntil > time.Now().Unix())
	full := len(b.peers) >= b.maxConnections
	b.mu.RUnlock()
	if reserved {
		http.Error(w, "device already connected; close the existing Agent before switching", http.StatusConflict)
		return
	}
	if full && !replacing {
		http.Error(w, "agent connection limit reached", http.StatusServiceUnavailable)
		return
	}
	connection := protocol.NewID()
	if desktop || strings.HasPrefix(device, "id/") && r.Header.Get(protocol.HostDesktopRequestHeader) == "1" {
		w.Header().Set(protocol.DesktopConnectionHeader, connection)
	}
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{})
	if err != nil {
		return
	}
	conn.SetReadLimit(32 << 20)
	now := time.Now()
	p := &peer{desktop: desktop, connectionID: connection, device: device, broker: b, conn: conn, credentialHash: TokenFingerprint(bearerToken(r.Header.Get("Authorization"))), pending: make(map[string]chan protocol.Response), done: make(chan struct{}), connectedAt: now, lastSeen: now}
	if !b.peerAuthorized(p) {
		_ = conn.Close(websocket.StatusPolicyViolation, "authorization revoked")
		return
	}

	b.mu.Lock()
	old := b.peers[device]
	if old != nil && (old.desktop || desktop || old.hostUntil > time.Now().Unix()) {
		b.mu.Unlock()
		p.close("device already connected")
		return
	}
	b.peers[device] = p
	b.mu.Unlock()
	if old != nil {
		old.close("replaced by a new connection")
	}
	go b.watchPeerAuthorization(p)
	go p.readLoop(func() {
		b.mu.Lock()
		if b.peers[device] == p {
			delete(b.peers, device)
		}
		b.mu.Unlock()
	})
}

func validBearer(r *http.Request, expected string) bool {
	if expected == "" {
		return false
	}
	provided := bearerToken(r.Header.Get("Authorization"))
	if len(provided) != len(expected) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

func bearerToken(header string) string {
	const prefix = "Bearer "
	if len(header) <= len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return ""
	}
	return strings.TrimSpace(header[len(prefix):])
}

// TokenFingerprint is used for in-memory connection authorization checks. It
// is intentionally one-way so peer status and broker state never retain a raw
// OAuth bearer value.
func TokenFingerprint(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// DisconnectDevice terminates the current remote authorization session for a
// device without changing its credentials. The Agent may reconnect if still
// authorized, but local session-scoped PTYs/Portal control are torn down.
func (b *Broker) DisconnectDevice(device string) {
	b.mu.RLock()
	p := b.peers[device]
	b.mu.RUnlock()
	if p != nil {
		p.close("remote session reset")
	}
}

func (b *Broker) Devices() []string {
	b.mu.RLock()
	devices := make([]string, 0, len(b.peers))
	for device := range b.peers {
		devices = append(devices, device)
	}
	b.mu.RUnlock()
	sort.Strings(devices)
	return devices
}

type DeviceStatus struct {
	ConnectionID string `json:"-"`
	Device       string
	Online       bool
	ConnectedAt  time.Time
	LastSeen     time.Time
	InFlight     int
	Capabilities protocol.AgentCapabilities
}

func (b *Broker) DeviceStatuses() map[string]DeviceStatus {
	b.mu.RLock()
	defer b.mu.RUnlock()
	statuses := make(map[string]DeviceStatus, len(b.peers))
	for name, peer := range b.peers {
		peer.stateMu.RLock()
		peer.pendingMu.Lock()
		statuses[name] = DeviceStatus{ConnectionID: peer.connectionID, Device: name, Online: true, ConnectedAt: peer.connectedAt, LastSeen: peer.lastSeen, InFlight: len(peer.pending), Capabilities: peer.capabilities}
		peer.pendingMu.Unlock()
		peer.stateMu.RUnlock()
	}
	return statuses
}
