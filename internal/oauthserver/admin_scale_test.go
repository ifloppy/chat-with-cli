package oauthserver

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestAdminRegistrationPolicyClosedAndManualCreation(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{PublicURL: "http://127.0.0.1:19811", Password: "admin-test-password-12345", StateDir: dir, Mode: ModePrivate}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	owner := s.users[s.usernames["owner"]]
	req := httptest.NewRequest(http.MethodPost, s.absolute("/admin/action"), nil)
	if err = s.applyAdminAction("set-mode", "", ModePublic, owner, req); err != nil {
		t.Fatal(err)
	}
	code := randomToken(24)
	s.mu.Lock()
	s.invites[tokenKey(code)] = inviteRecord{Expires: time.Now().Add(time.Hour).Unix(), UsesRemaining: 1}
	s.mu.Unlock()
	if err = s.applyAdminAction("set-registration-policy", "", "closed", owner, req); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	open, invite := s.registrationPolicyLocked(time.Now())
	consumed := s.consumeInviteLocked(code, time.Now())
	s.mu.Unlock()
	if open || invite || consumed {
		t.Fatal("closed policy allowed self-registration or invite")
	}
	if err = s.applyAdminAction("create-user", "created-by-admin", "manual-user-password-12345", owner, req); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.mu.Lock()
	open, invite = s.registrationPolicyLocked(time.Now())
	_, exists := s.usernames["created-by-admin"]
	s.mu.Unlock()
	if open || invite || !exists || s.cfg.Mode != ModePublic {
		t.Fatal("registration policy/account did not persist")
	}
	if err = s.applyAdminAction("set-registration-policy", "", "invite", owner, req); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	open, invite = s.registrationPolicyLocked(time.Now())
	s.mu.Unlock()
	if open || !invite {
		t.Fatal("invite-only did not restore existing valid invite")
	}
	if !requiresFreshAdminAuth("set-registration-policy", "open") || !requiresFreshAdminAuth("set-registration-policy", "invite") || requiresFreshAdminAuth("set-registration-policy", "closed") {
		t.Fatal("incorrect fresh admin authorization policy")
	}
}

func TestAdminLargeUserListPaginationAndFilter(t *testing.T) {
	s, err := New(Config{PublicURL: "http://127.0.0.1:19812", Password: "admin-test-password-12345", StateDir: t.TempDir(), Mode: ModePrivate})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	owner := s.users[s.usernames["owner"]]
	s.mu.Lock()
	for i := 0; i < 1200; i++ {
		id := fmt.Sprintf("test-id-%04d", i)
		username := fmt.Sprintf("test-user-%04d", i)
		s.users[id] = User{ID: id, Username: username, CreatedAt: int64(i + 1), Disabled: i%2 == 0}
		s.usernames[username] = id
	}
	s.mu.Unlock()
	q := parseAdminQuery(url.Values{"section": {"users"}, "q": {"test-user"}, "size": {"50"}, "page": {"2"}})
	data := s.adminData(owner, q)
	if data.Pager.Total != 1200 || data.Pager.Page != 2 || data.Pager.Pages != 24 || len(data.UserList) != 50 || data.UserList[0].Username != "test-user-0050" || data.UserList[49].Username != "test-user-0099" {
		t.Fatalf("bad page: %+v rows=%d", data.Pager, len(data.UserList))
	}
	if len(data.Devices) != 0 || len(data.Tokens) != 0 || len(data.UsageUsers) != 0 {
		t.Fatal("user page included unrelated lists")
	}
	q.Filter = "disabled"
	q.Page = 999999
	data = s.adminData(owner, q)
	if data.Pager.Total != 600 || data.Pager.Page != 12 || len(data.UserList) != 50 {
		t.Fatalf("bad filter/clamp: %+v", data.Pager)
	}
	for _, u := range data.UserList {
		if !u.Disabled {
			t.Fatal("disabled filter returned active user")
		}
	}
	rr := httptest.NewRecorder()
	s.renderAdmin(rr, httptest.NewRequest(http.MethodGet, s.absolute("/admin?section=users&q=test-user&size=25&page=2"), nil), owner)
	body := rr.Body.String()
	if !strings.Contains(body, "test-user-0025") || strings.Contains(body, "test-user-0000") || strings.Contains(body, "test-user-1199") || !strings.Contains(body, "Create user") || !strings.Contains(body, "aria-current=\"page\"") {
		t.Fatal("rendered user page missing pagination or creation controls")
	}
}
