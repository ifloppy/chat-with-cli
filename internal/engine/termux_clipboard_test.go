//go:build !windows

package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAndroidClipboardOptInAndNoFallback(t *testing.T) {
	state := t.TempDir()
	e := &Engine{cfg: Config{StateDir: state, AllowComputerControl: true}}
	mode := filepath.Join(state, ClipboardModeFile)
	pair := filepath.Join(state, ClipboardPairFile)
	setMode := func(value string, perm os.FileMode) {
		t.Helper()
		if err := os.WriteFile(mode, []byte(value+"\n"), perm); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(mode, perm); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	calls := 0
	rejected := errors.New("official helper reported failure")
	payload := "  中文🌙\n第二行\n "
	fake := func(_ context.Context, value string) error {
		calls++
		if value != payload {
			t.Fatal("payload altered")
		}
		return rejected
	}
	if got := e.clipboardBackend(true); got != ClipboardModeOff {
		t.Fatalf("no opt-in: %q", got)
	}
	if err := os.WriteFile(pair, []byte(strings.Repeat("a", 64)+"."+strings.Repeat("b", 64)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := e.clipboardBackend(true); got != ClipboardModeAPK {
		t.Fatalf("legacy pairing: %q", got)
	}
	setMode(ClipboardModeTermux, 0600)
	if got := e.clipboardBackend(true); got != ClipboardModeTermux {
		t.Fatalf("Termux mode: %q", got)
	}
	for _, in := range []string{"", "\t \n \u3000", "\x00", "\xff", strings.Repeat("x", androidClipboardLimit+1)} {
		if err := e.writeAndroidClipboard(ctx, in, true, fake); err == nil {
			t.Fatal("invalid text entered helper")
		}
	}
	if err := e.writeAndroidClipboard(ctx, payload, true, fake); !errors.Is(err, rejected) || calls != 1 {
		t.Fatal("did not select Termux exclusively or faithfully report failure")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := e.writeAndroidClipboard(canceled, payload, true, fake); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled authorization ignored")
	}
	if err := e.writeAndroidClipboard(ctx, payload, false, fake); err == nil {
		t.Fatal("non-Android enabled")
	}
	e.cfg.AllowComputerControl = false
	if err := e.writeAndroidClipboard(ctx, payload, true, fake); err == nil {
		t.Fatal("computer-control grant bypassed")
	}
	e.cfg.AllowComputerControl = true
	for _, off := range []struct {
		value string
		mode  os.FileMode
	}{
		{ClipboardModeOff, 0600}, {"invalid", 0600}, {ClipboardModeTermux, 0644},
	} {
		setMode(off.value, off.mode)
		if e.clipboardBackend(true) != ClipboardModeOff || e.writeAndroidClipboard(ctx, payload, true, fake) == nil {
			t.Fatal("disabled or insecure setting used a fallback")
		}
	}
	if calls != 1 {
		t.Fatal("unauthorized inputs reached helper")
	}
	setMode(ClipboardModeAPK, 0600)
	if e.clipboardBackend(true) != ClipboardModeAPK {
		t.Fatal("explicit APK fallback option lost")
	}
	if err := os.Remove(pair); err != nil {
		t.Fatal(err)
	}
	if e.clipboardBackend(true) != ClipboardModeOff {
		t.Fatal("APK unpair did not revoke")
	}
}
