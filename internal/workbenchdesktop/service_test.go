package workbenchdesktop

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"image/jpeg"
	"os"
	"testing"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/protocol"
)

func TestDesktopClosedByDefault(t *testing.T) {
	var disabled Service
	if _, err := disabled.Handle(t.Context(), json.RawMessage(`{"Op":"open"}`)); err == nil {
		t.Fatal("unconfigured desktop accepted")
	}
	for _, cmd := range []Command{{Op: "shell"}, {Op: "key", Key: "Control_L"}, {Op: "key", Key: "Escape+X"}, {Op: "click", X: -1}, {Op: "click", Y: 620}} {
		if valid(cmd) {
			t.Fatalf("invalid input accepted: %+v", cmd)
		}
	}
}

// This test never uses a host display. The opt-in provider must construct
// its own new PID, mount, IPC and network namespaces for each invocation.
func TestDedicatedDisplay(t *testing.T) {
	if os.Getenv("CWC_PRIVATE_DISPLAY_TEST") != "1" {
		t.Skip("requires explicit Linux virtual desktop test opt-in")
	}
	svc, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	scope := protocol.WorkbenchScope{Route: "fixture", BrowserID: "browser", UserID: "guest", GrantID: "grant", ExpiresAt: time.Now().Add(time.Minute)}
	ctx, cancel := context.WithCancel(protocol.WithWorkbenchScope(t.Context(), scope))
	defer cancel()
	var id string
	send := func(op, key string) string {
		t.Helper()
		raw, _ := json.Marshal(Command{Op: op, Key: key, ID: id})
		result, err := svc.Handle(ctx, raw)
		if err != nil {
			t.Fatalf("%s: %v", op, err)
		}
		var frame Frame
		if json.Unmarshal(result, &frame) != nil || frame.ID == "" {
			t.Fatal("missing frame")
		}
		id = frame.ID
		buf, err := base64.StdEncoding.DecodeString(frame.JPEG)
		if err != nil {
			t.Fatal("invalid image encoding")
		}
		img, err := jpeg.Decode(bytes.NewReader(buf))
		if err != nil || img.Bounds().Dx() != 960 || img.Bounds().Dy() != 620 {
			t.Fatal("wrong isolated display size")
		}
		return frame.JPEG
	}
	send("open", "")
	svc.mu.Lock()
	done := svc.active.done
	svc.mu.Unlock()
	scope.BrowserID = "other"
	raw, _ := json.Marshal(Command{Op: "frame", ID: id})
	if _, err = svc.Handle(protocol.WithWorkbenchScope(ctx, scope), raw); err == nil {
		t.Fatal("wrong browser read frame")
	}
	if _, err = svc.Handle(ctx, json.RawMessage(`{"Op":"open"}`)); err == nil {
		t.Fatal("second controller allowed")
	}
	send("kcalc", "")
	before := send("frame", "")
	send("key", "2")
	send("key", "+")
	send("key", "3")
	if send("key", "Return") == before {
		t.Fatal("real application did not repaint")
	}
	send("kwrite", "")
	send("key", "x")
	cancel()
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		t.Fatal("orphaned private display")
	}
	if _, err = svc.Handle(ctx, raw); err == nil {
		t.Fatal("display readable after disconnect")
	}
}
