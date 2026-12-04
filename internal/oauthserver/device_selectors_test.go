package oauthserver

import (
	"testing"
	"time"
)

func TestAccountDeviceSelectorsPersistAndEnforceAccess(t *testing.T) {
	f := newControlFixture(t, false)
	s := f.server
	byRoute := func(server *Server, user, route string) OwnedMCPDevice {
		t.Helper()
		for _, d := range server.OwnedMCPDevices(user) {
			if d.Route == route {
				return d
			}
		}
		t.Fatalf("missing route %q", route)
		return OwnedMCPDevice{}
	}
	assertRoute := func(server *Server, user, selector, want string) {
		t.Helper()
		got, ok := server.ResolveOwnedMCPDevice(user, selector)
		if got != want || ok != (want != "") {
			t.Fatalf("user=%s selector=%q got=%q ok=%v want=%q", user, selector, got, ok, want)
		}
	}
	shared := byRoute(s, f.guest.ID, controlTestRoute)
	owned := byRoute(s, f.guest.ID, controlOtherRoute)
	owner := byRoute(s, f.owner.ID, controlTestRoute)
	if shared.Selector != "d/1" || owned.Selector != "d/2" || owner.Selector != "d/1" {
		t.Fatalf("unexpected selectors: %+v %+v %+v", shared, owned, owner)
	}
	assertRoute(s, f.guest.ID, "", "")
	assertRoute(s, f.owner.ID, "", controlTestRoute)
	assertRoute(s, f.other.ID, "", controlTestRoute)
	assertRoute(s, f.owner.ID, owned.Selector, "")
	assertRoute(s, f.guest.ID, shared.Selector, controlTestRoute)
	assertRoute(s, f.guest.ID, owned.Selector, controlOtherRoute)
	s.mu.Lock()
	if err := s.setAccountAliasLocked(f.guest.ID, controlTestRoute, " Laptop "); err != nil {
		s.mu.Unlock()
		t.Fatal(err)
	}
	if err := s.setAccountAliasLocked(f.guest.ID, controlOtherRoute, "LAPTOP"); err == nil {
		s.mu.Unlock()
		t.Fatal("duplicate alias accepted")
	}
	if err := s.setAccountAliasLocked(f.owner.ID, controlTestRoute, "different"); err != nil {
		s.mu.Unlock()
		t.Fatal(err)
	}
	if err := s.setAccountAliasLocked(f.owner.ID, controlOtherRoute, "forbidden"); err == nil {
		s.mu.Unlock()
		t.Fatal("unauthorized alias accepted")
	}
	snapshot := s.snapshotMutableStateLocked()
	if err := s.setAccountAliasLocked(f.guest.ID, controlTestRoute, "temporary"); err != nil {
		s.mu.Unlock()
		t.Fatal(err)
	}
	s.restoreMutableStateLocked(snapshot)
	if err := s.saveLocked(); err != nil {
		s.mu.Unlock()
		t.Fatal(err)
	}
	s.mu.Unlock()
	assertRoute(s, f.guest.ID, "alias/LAPTOP", controlTestRoute)
	assertRoute(s, f.owner.ID, "alias/laptop", "")
	assertRoute(s, f.owner.ID, "alias/different", controlTestRoute)
	assertRoute(s, f.guest.ID, "alias/temporary", "")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := New(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if d := byRoute(reopened, f.guest.ID, controlTestRoute); d.Selector != shared.Selector || d.Alias != "laptop" {
		t.Fatalf("selector not persisted: %+v", d)
	}
	assertRoute(reopened, f.guest.ID, "alias/laptop", controlTestRoute)
	reopened.mu.Lock()
	g := reopened.deviceShares[deviceShareKey(controlTestRoute, f.guest.ID)]
	g.ExpiresAt = time.Now().Add(-time.Second).Unix()
	reopened.deviceShares[deviceShareKey(controlTestRoute, f.guest.ID)] = g
	reopened.mu.Unlock()
	assertRoute(reopened, f.guest.ID, shared.Selector, "")
	assertRoute(reopened, f.guest.ID, "alias/laptop", "")
	assertRoute(reopened, f.guest.ID, "", controlOtherRoute)
	reopened.mu.Lock()
	delete(reopened.devices, controlOtherRoute)
	reopened.retiredDevices[controlOtherRoute] = true
	const newRoute = "id/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	reopened.devices[newRoute] = f.guest.ID
	reopened.ensureDeviceRecordLocked(newRoute, f.guest.ID)
	reopened.mu.Unlock()
	if d := byRoute(reopened, f.guest.ID, newRoute); d.Selector != "d/3" {
		t.Fatalf("retired number reused: %+v", d)
	}
	assertRoute(reopened, f.guest.ID, owned.Selector, "")
	assertRoute(reopened, f.guest.ID, "", newRoute)
}
