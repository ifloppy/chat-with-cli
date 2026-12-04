//go:build windows

package engine

import (
	"bytes"
	"context"
	"image"
	"strings"
	"testing"
	"unsafe"
)

func TestWindowsInputABI(t *testing.T) {
	size := uintptr(40)
	offset := uintptr(8)
	if unsafe.Sizeof(uintptr(0)) == 4 {
		size = 28
		offset = 4
	}
	if unsafe.Sizeof(winInput{}) != size || unsafe.Offsetof(winInput{}.Data) != offset {
		t.Fatalf("incorrect INPUT ABI: size=%d offset=%d", unsafe.Sizeof(winInput{}), unsafe.Offsetof(winInput{}.Data))
	}
	events, err := winKeyEvents("ctrl+shift+p")
	if err != nil || len(events) != 6 {
		t.Fatalf("events %d, err=%v", len(events), err)
	}
	want := []uint16{0x11, 0x10, 'P', 'P', 0x10, 0x11}
	for i, in := range events {
		k := *(*winKeyboardInput)(unsafe.Pointer(&in.Data))
		if in.Type != 1 || k.VK != want[i] || ((k.Flags&2) != 0) != (i >= 3) {
			t.Fatalf("event %d: %+v", i, k)
		}
	}
	for _, key := range []string{"", "ctrl+ctrl", "ctrl+unknown", "ctrl++p"} {
		if _, err := winKeyEvents(key); err == nil {
			t.Fatalf("accepted %q", key)
		}
	}
	unicode := winKey(0, 0x4e2d, 4)
	k := *(*winKeyboardInput)(unsafe.Pointer(&unicode.Data))
	if k.Scan != 0x4e2d || k.Flags != 4 {
		t.Fatalf("Unicode event: %+v", k)
	}
}

func TestWindowsComputerPermissions(t *testing.T) {
	e, err := New(Config{Roots: []string{t.TempDir()}, StateDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err = e.Screenshot(ctx, ComputerScreenshotInput{}); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("screenshot: %v", err)
	}
	if err = e.ComputerKey(ctx, ComputerKeyInput{Keys: "Return"}); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("key: %v", err)
	}
	if info := e.ComputerInfo(); info.SessionType != "windows" || info.AccessibilityAvailable || info.ScreenAllowed || info.ControlAllowed {
		t.Fatalf("bad capability metadata: %+v", info)
	}
	if _, err = connectATSPI(); err == nil || !strings.Contains(err.Error(), "Windows UI Automation") {
		t.Fatalf("unexpected UI error: %v", err)
	}
}

func TestWindowsComputerDesktopCapture(t *testing.T) {
	e, err := New(Config{Roots: []string{t.TempDir()}, StateDir: t.TempDir(), AllowScreen: true, AllowAccessibility: true})
	if err != nil {
		t.Fatal(err)
	}
	info := e.ComputerInfo()
	t.Logf("Windows capabilities: %+v", info)
	if !info.ScreenAvailable {
		t.Skipf("no interactive Windows desktop: %s", info.DesktopError)
	}
	if info.ScreenshotBackend != "win32-gdi" || !info.InputAvailable {
		t.Fatalf("incorrect backend: %+v", info)
	}
	ctx := context.Background()
	for _, format := range []string{"png", "jpeg"} {
		shot, err := e.Screenshot(ctx, ComputerScreenshotInput{Format: format})
		if err != nil {
			t.Fatal(err)
		}
		cfg, got, err := image.DecodeConfig(bytes.NewReader(shot.Data))
		if err != nil || got != format || cfg.Width != shot.Width || cfg.Height != shot.Height {
			t.Fatalf("invalid capture %s %dx%d: %v", got, cfg.Width, cfg.Height, err)
		}
		t.Logf("captured %s: %dx%d, %d bytes", format, shot.Width, shot.Height, len(shot.Data))
	}
	out, err := e.ComputerObserve(ctx, ComputerObserveInput{})
	if err != nil || out.Screenshot == nil || !strings.Contains(out.UIError, "Windows UI Automation") {
		t.Fatalf("observe did not fall back: %v, UI error=%q", err, out.UIError)
	}
}

func TestWindowsPartialInputRelease(t *testing.T) {
	chord, err := winKeyEvents("ctrl+shift+p")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ n, want int }{{0, 0}, {1, 1}, {2, 2}, {3, 3}, {4, 2}, {5, 1}, {6, 0}} {
		got := winReleasePrefix(chord[:tc.n])
		if len(got) != tc.want {
			t.Fatalf("prefix %d: got %d want %d", tc.n, len(got), tc.want)
		}
		for _, in := range got {
			k := *(*winKeyboardInput)(unsafe.Pointer(&in.Data))
			if k.Flags&2 == 0 {
				t.Fatal("not key up")
			}
		}
	}
	got := winReleasePrefix([]winInput{winMouse(128, 1)})
	if len(got) != 1 || got[0].Data.Flags != 256 || got[0].Data.Data != 1 {
		t.Fatalf("incorrect X button release: %+v", got)
	}
}
