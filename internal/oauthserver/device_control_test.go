package oauthserver

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/authzctx"
	"github.com/ifloppy/chat-with-cli/internal/mcpserver"
)

const controlTestRoute = "id/cccccccccccccccccccccccccccccccc"
const controlOtherRoute = "id/dddddddddddddddddddddddddddddddd"

type controlFixture struct {
	server              *Server
	cfg                 Config
	owner, guest, other User
}

func newControlFixture(t *testing.T, meter bool) controlFixture {
	t.Helper()
	cfg := Config{PublicURL: "http://127.0.0.1:19814", StateDir: t.TempDir(), Mode: ModePublic, UsageMeteringEnabled: meter, UsageDefaultQuotaBytes: 1 << 20}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	s.mu.Lock()
	defer s.mu.Unlock()
	makeUser := func(name string) User {
		u, e := s.createUserLocked(name, "control-test-password-12345")
		if e != nil {
			t.Fatal(e)
		}
		return u
	}
	owner, guest, other := makeUser("control-owner"), makeUser("control-guest"), makeUser("control-other")
	for route, u := range map[string]User{controlTestRoute: owner, controlOtherRoute: guest} {
		s.devices[route] = u.ID
		rec := s.ensureDeviceRecordLocked(route, u.ID)
		rec.DisplayName = "workstation-" + u.Username
		s.deviceRecords[route] = rec
	}
	now := time.Now().Unix()
	for _, u := range []User{guest, other} {
		s.deviceShares[deviceShareKey(controlTestRoute, u.ID)] = deviceShare{ID: randomToken(24), Route: controlTestRoute, OwnerID: owner.ID, RecipientID: u.ID, CreatedAt: now, InviteExpires: now + int64(shareInviteLifetime/time.Second), AcceptedAt: now, Permissions: shareAll}
	}
	s.clients["control-client"] = Client{ID: "control-client", Approved: true}
	if err = s.saveLocked(); err != nil {
		t.Fatal(err)
	}
	return controlFixture{s, cfg, owner, guest, other}
}
func TestSharePermissionCatalogAndProfiles(t *testing.T) {
	for _, tool := range mcpserver.ToolCatalog() {
		if tool.Name == "computer_clipboard_set" {
			if shareToolPermission(tool.Name) != 0 {
				t.Fatal("clipboard must not inherit any share permission")
			}
			continue
		}
		if shareToolPermission(tool.Name) == 0 {
			t.Errorf("unclassified tool %s", tool.Name)
		}
	}
	for _, tc := range []struct {
		profile string
		keys    []string
		want    sharePermissions
		invalid bool
	}{
		{"", nil, shareAll, false},
		{"read-only", nil, shareFileRead | shareScreenRead, false},
		{"browser", nil, shareScreenRead | shareGUI | shareMCPCall, false},
		{"developer", nil, shareFileRead | shareFileWrite | shareShell | shareMCPCall, false},
		{"full", nil, shareAll, false},
		{"custom", []string{"file-read", "mcp-manage"}, shareFileRead | shareMCPManage, false},
		{"custom", nil, 0, true},
		{"custom", []string{"file-read", "unknown"}, 0, true},
		{"unexpected", nil, 0, true},
	} {
		got, err := parseSharePermissions(url.Values{"permission_profile": {tc.profile}, "permission": tc.keys})
		if (err != nil) != tc.invalid || got != tc.want {
			t.Errorf("%+v => %v %v", tc, got, err)
		}
	}
	if (deviceShare{}).permissions() != shareAll {
		t.Fatal("old grants must preserve full permissions")
	}
}
func TestClipboardGuardRequiresCurrentOwner(t *testing.T) {
	f := newControlFixture(t, false)
	s := f.server
	for _, user := range []User{f.guest, f.other} {
		ctx := authzctx.WithUserID(context.Background(), user.ID)
		if _, done, err := s.BeginDeviceCall(ctx, controlTestRoute, "computer_clipboard_set"); err == nil {
			done()
			t.Fatal("full device share acquired clipboard write")
		}
	}
	ctx := authzctx.WithUserID(context.Background(), f.owner.ID)
	guarded, done, err := s.BeginDeviceCall(ctx, controlTestRoute, "computer_clipboard_set")
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	if !authzctx.Allowed(guarded) {
		t.Fatal("owner denied")
	}
	s.mu.Lock()
	delete(s.devices, controlTestRoute)
	s.mu.Unlock()
	if authzctx.Allowed(guarded) {
		t.Fatal("removed owner still authorized")
	}
}

func TestSharedToolGuardEnforcesPermissionAndGrantIdentity(t *testing.T) {
	f := newControlFixture(t, false)
	s := f.server
	s.mu.Lock()
	key := deviceShareKey(controlTestRoute, f.guest.ID)
	g := s.deviceShares[key]
	g.Permissions = shareFileRead | shareScreenRead
	s.deviceShares[key] = g
	s.mu.Unlock()
	guestCtx := authzctx.WithUserID(context.Background(), f.guest.ID)
	ownerCtx := authzctx.WithUserID(context.Background(), f.owner.ID)
	for _, method := range []string{"fs_read", "computer_screenshot", "system_info"} {
		ctx, done, err := s.BeginDeviceCall(guestCtx, controlTestRoute, method)
		if err != nil {
			t.Fatalf("%s denied: %v", method, err)
		}
		if !authzctx.Allowed(ctx) {
			t.Fatal("authorized call invalidated")
		}
		done()
	}
	for _, method := range []string{"fs_write", "task_start", "computer_click", "mcp_tool_call", "mcp_server_manage", "audit_recent", "future_tool"} {
		_, done, err := s.BeginDeviceCall(guestCtx, controlTestRoute, method)
		if err == nil {
			done()
			t.Errorf("read-only grant allowed %s", method)
		}
	}
	_, done, err := s.BeginDeviceCall(ownerCtx, controlTestRoute, "task_start")
	if err != nil {
		t.Fatal(err)
	}
	done()
	if _, done, err := s.BeginDeviceCall(context.Background(), controlTestRoute, "fs_read"); err == nil {
		done()
		t.Fatal("unauthenticated call allowed")
	}
	guarded, done, err := s.BeginDeviceCall(guestCtx, controlTestRoute, "fs_read")
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	s.mu.Lock()
	delete(s.deviceShares, key)
	s.mu.Unlock()
	if authzctx.Allowed(guarded) {
		t.Fatal("revoked grant remains valid")
	}
	s.mu.Lock()
	g.ID = randomToken(24)
	s.deviceShares[key] = g
	s.mu.Unlock()
	if authzctx.Allowed(guarded) {
		t.Fatal("new grant resurrected an in-flight call")
	}
}
func TestDeviceExclusiveControlLifecycle(t *testing.T) {
	f := newControlFixture(t, false)
	s := f.server
	ownerCtx := authzctx.WithUserID(context.Background(), f.owner.ID)
	guestCtx := authzctx.WithUserID(context.Background(), f.guest.ID)
	otherCtx := authzctx.WithUserID(context.Background(), f.other.ID)
	call := func(ctx context.Context, want bool) func() {
		t.Helper()
		_, done, err := s.BeginDeviceCall(ctx, controlTestRoute, "system_info")
		if (err == nil) != want {
			t.Fatalf("call want=%v err=%v", want, err)
		}
		if done == nil {
			return func() {}
		}
		return done
	}
	action := func(user User, name string, want bool) {
		t.Helper()
		s.mu.Lock()
		err := s.controlActionLocked(user.ID, controlTestRoute, name)
		s.mu.Unlock()
		if (err == nil) != want {
			t.Fatalf("%s want=%v err=%v", name, want, err)
		}
	}
	mode := func(user User, value string, want bool) {
		t.Helper()
		s.mu.Lock()
		err := s.setControlModeLocked(user.ID, controlTestRoute, value)
		s.mu.Unlock()
		if (err == nil) != want {
			t.Fatalf("mode %s want=%v err=%v", value, want, err)
		}
	}
	a, b := call(guestCtx, true), call(ownerCtx, true)
	mode(f.owner, "exclusive", false)
	a()
	b()
	mode(f.guest, "exclusive", false)
	mode(f.owner, "exclusive", true)
	a = call(guestCtx, true)
	b = call(guestCtx, true)
	call(ownerCtx, false)
	call(otherCtx, false)
	action(f.other, "take-device-control", false)
	action(f.owner, "take-device-control", false)
	action(f.guest, "release-device-control", false)
	// Expiry must not let another user enter while a Relay RPC is in flight.
	s.mu.Lock()
	s.deviceControls[controlTestRoute].Until = time.Now().Add(-time.Minute)
	s.mu.Unlock()
	call(otherCtx, false)
	a()
	b()
	s.mu.Lock()
	view := s.controlViewLocked(controlTestRoute, f.guest.ID, time.Now())
	s.mu.Unlock()
	if !view.Exclusive || view.Controller != f.guest.Username || view.ControlBusy || !view.CanRelease || view.ControlExpires.Before(time.Now()) {
		t.Fatalf("bad idle lease: %+v", view)
	}
	action(f.owner, "take-device-control", true)
	call(guestCtx, false)
	a = call(ownerCtx, true)
	a()
	action(f.guest, "release-device-control", false)
	action(f.owner, "release-device-control", true)
	a = call(otherCtx, true)
	a()
	s.mu.Lock()
	s.deviceControls[controlTestRoute].Until = time.Now().Add(-time.Second)
	s.mu.Unlock()
	a = call(guestCtx, true)
	a()
	// Mode survives restart, lease does not.
	s.mu.Lock()
	err := s.saveLocked()
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := New(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	restarted.mu.Lock()
	view = restarted.controlViewLocked(controlTestRoute, f.owner.ID, time.Now())
	restarted.mu.Unlock()
	if !view.Exclusive || view.Controller != "" {
		t.Fatalf("persisted mode or ephemeral lease incorrect: %+v", view)
	}
	_, done, err := restarted.BeginDeviceCall(ownerCtx, controlTestRoute, "system_info")
	if err != nil {
		t.Fatal(err)
	}
	done()
}
func TestSharedDeviceHTTPAndAgentTrafficChargedToOwner(t *testing.T) {
	f := newControlFixture(t, true)
	s := f.server
	s.mu.Lock()
	issue := func(resource string) string {
		a, _, _, e := s.issueTokensLocked("control-client", f.guest.ID, s.absolute(resource), "mcp offline_access")
		if e != nil {
			t.Fatal(e)
		}
		return a
	}
	accountToken, pinnedToken := issue("/mcp"), issue("/mcp/"+controlTestRoute)
	s.mu.Unlock()
	const response = "response"
	var forwarded int
	handler := s.ProtectScopedResource("mcp", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, e := io.ReadAll(r.Body)
		if e != nil {
			t.Error(e)
			return
		}
		var input struct {
			Params struct {
				Name      string
				Arguments struct{ Device string }
			}
		}
		if e = json.Unmarshal(raw, &input); e != nil {
			t.Error(e)
			return
		}
		if input.Params.Name == "devices_list" {
			io.WriteString(w, response)
			return
		}
		user, _ := authzctx.UserID(r.Context())
		_, route, _, _ := s.resourceParts(s.absolute(r.URL.EscapedPath()))
		if route == "" {
			route, _ = s.ResolveOwnedMCPDevice(user, input.Params.Arguments.Device)
		}
		// An artificial route mismatch verifies the Broker cannot dispatch a call
		// billed to a different device or account.
		if input.Params.Name == "mismatch" {
			route = controlOtherRoute
		}
		_, done, e := s.BeginDeviceCall(r.Context(), route, "system_info")
		if e != nil {
			http.Error(w, e.Error(), http.StatusForbidden)
			return
		}
		defer done()
		forwarded++
		s.RecordRelayTraffic(route, 7)
		io.WriteString(w, response)
	}))
	invoke := func(path, token, name, selector string, want int) int64 {
		t.Helper()
		body := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":{"device":%q}}}`, name, selector)
		req := httptest.NewRequest(http.MethodPost, s.absolute(path), strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != want {
			t.Fatalf("%s %s => %d want %d %s", path, name, rr.Code, want, rr.Body.String())
		}
		return int64(len(body) + rr.Body.Len())
	}
	usage := func(u User) usageRecord { s.mu.Lock(); defer s.mu.Unlock(); return s.usage[u.ID] }
	n := invoke("/mcp", accountToken, "system_info", controlTestRoute, 200) + 7
	n += invoke("/mcp/"+controlTestRoute, pinnedToken, "system_info", "", 200) + 7
	n += invoke("/mcp", accountToken, "system_info", "workstation-"+f.owner.Username, 200) + 7
	if usage(f.owner).UsedBytes != n || usage(f.guest).UsedBytes != 0 {
		t.Fatalf("owner=%+v guest=%+v want=%d", usage(f.owner), usage(f.guest), n)
	}
	guestBytes := invoke("/mcp", accountToken, "devices_list", "", 200)
	if usage(f.guest).UsedBytes != guestBytes || usage(f.owner).UsedBytes != n {
		t.Fatal("account-only traffic billed incorrectly")
	}
	// Quota exhaustion of the guest must not prevent a call paid by the owner.
	s.mu.Lock()
	g := s.usage[f.guest.ID]
	g.QuotaBytes = g.UsedBytes
	s.usage[f.guest.ID] = g
	s.mu.Unlock()
	n += invoke("/mcp", accountToken, "system_info", controlTestRoute, 200) + 7
	n += invoke("/mcp/"+controlTestRoute, pinnedToken, "system_info", "", 200) + 7
	invoke("/mcp", accountToken, "devices_list", "", 402)
	if usage(f.owner).UsedBytes != n || usage(f.guest).UsedBytes != guestBytes {
		t.Fatal("guest quota affected owner-paid request")
	}
	// Deliberately misroute to a device owned by the recipient: deny before forwarding.
	invoke("/mcp", accountToken, "mismatch", controlTestRoute, 403)
	if forwarded != 5 {
		t.Fatalf("unexpected forwarded calls: %d", forwarded)
	}
	s.mu.Lock()
	o := s.usage[f.owner.ID]
	o.QuotaBytes = o.UsedBytes
	s.usage[f.owner.ID] = o
	s.mu.Unlock()
	invoke("/mcp", accountToken, "system_info", controlTestRoute, 402)
	invoke("/mcp/"+controlTestRoute, pinnedToken, "system_info", "", 402)
	if forwarded != 5 {
		t.Fatal("exhausted owner quota forwarded RPC")
	}
}
