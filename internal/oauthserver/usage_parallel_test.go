package oauthserver

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestMeteringReservationsProtectAvailableBytes(t *testing.T) {
	f := newControlFixture(t, true)
	s := f.server
	path := "/mcp/" + controlTestRoute
	s.mu.Lock()
	token, _, _, err := s.issueTokensLocked("control-client", f.owner.ID, s.absolute(path), "mcp offline_access")
	s.usage[f.owner.ID] = usageRecord{QuotaBytes: 12}
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}, 2), make(chan struct{})
	handler := s.ProtectScopedResource("mcp", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		entered <- struct{}{}
		<-release
		_, _ = w.Write([]byte("OK"))
	}))
	start := func(body string, unknown bool) <-chan int {
		result := make(chan int, 1)
		go func() {
			req := httptest.NewRequest(http.MethodPost, s.absolute(path), strings.NewReader(body))
			if unknown {
				req.ContentLength = -1
			}
			req.Header.Set("Authorization", "Bearer "+token)
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			result <- rr.Code
		}()
		return result
	}
	a := start("12345678", true)
	select {
	case <-entered:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("first call did not start")
	}
	b := start("abcdef", false)
	select {
	case status := <-b:
		if status != 429 {
			close(release)
			t.Fatalf("expected temporary 429, got %d", status)
		}
	case <-time.After(time.Second):
		close(release)
		t.Fatal("duplicate use of reserved quota or waiting behind long poll")
	}
	close(release)
	if <-a != 200 || <-start("more", false) != 402 {
		t.Fatal("quota settlement not enforced")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.usage[f.owner.ID].UsedBytes != 10 || len(s.usageReservations) != 0 {
		t.Fatal("incorrect settlement or leaked reservation")
	}
}
