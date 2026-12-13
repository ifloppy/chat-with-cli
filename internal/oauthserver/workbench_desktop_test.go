package oauthserver

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/protocol"
	"github.com/ifloppy/chat-with-cli/internal/workbenchdesktop"
)

func TestWorkbenchDesktopBrowser(t *testing.T) {
	if os.Getenv("CWC_PRIVATE_DISPLAY_TEST") != "1" || os.Getenv("CWC_WORKBENCH_BROWSER_TEST") != "1" {
		t.Skip("requires opt-in isolated Linux desktop and Chromium")
	}
	svc, err := workbenchdesktop.New()
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	f := newWorkbenchLoopback(t, protocol.WorkbenchHandlers{protocol.WorkbenchDesktop: svc.Handle}, workbenchDesktop)
	mux := http.NewServeMux()
	f.pilot.registerGrantRoutes(mux)
	f.pilot.registerDesktop(mux)
	f.mux.Handle("/account/", SecurityHeaders(mux))
	owner, _ := f.ownerPost.Cookie(sessionCookie)
	guest, _ := f.guestPost.Cookie(sessionCookie)
	cmd := exec.CommandContext(t.Context(), "python3", "../../scripts/test-workbench-desktop.py")
	cmd.Env = append(os.Environ(), "CWC_TEST_RELAY="+f.cfg.PublicURL, "CWC_TEST_COOKIE="+sessionCookie, "CWC_TEST_OWNER="+owner.Value, "CWC_TEST_GUEST="+guest.Value)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("browser failed: %v\n%s", err, output)
	}
	fmt.Print(string(output))
	limit := time.Now().Add(6 * time.Second)
	for svc.Active() && time.Now().Before(limit) {
		time.Sleep(50 * time.Millisecond)
	}
	if svc.Active() {
		t.Fatal("private display still running after revoke")
	}
}

func TestWorkbenchDesktopRejectsWrongBrowserAndRateLimitsFrames(t *testing.T) {
	var disabled workbenchdesktop.Service
	f := newWorkbenchLoopback(t, protocol.WorkbenchHandlers{protocol.WorkbenchDesktop: disabled.Handle}, workbenchDesktop)
	mux := http.NewServeMux()
	f.pilot.registerDesktop(mux)
	frame := func(post *http.Request) *httptest.ResponseRecorder {
		r := post.Clone(t.Context())
		r.URL.Path = desktopBase + "frame"
		r.PostForm.Set("route", f.route)
		r.PostForm.Set("grant_id", f.grantID)
		r.PostForm.Set("session", "fixture")
		r.PostForm.Set("op", "frame")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	if frame(f.ownerPost).Code != http.StatusForbidden || frame(f.otherPost).Code != http.StatusForbidden {
		t.Fatal("wrong browser not rejected")
	}
	for i := 0; i < 20; i++ {
		if !f.server.allowRate(f.guestPost, "workbench-desktop-event", 20, time.Second) {
			t.Fatal("unauthorized browsers consumed desktop budget")
		}
	}
	if w := frame(f.guestPost); w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Fatalf("desktop burst not rate limited: %d", w.Code)
	}
}
