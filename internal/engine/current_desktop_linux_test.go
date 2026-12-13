//go:build linux && !android

package engine

import (
	"bytes"
	"context"
	"fmt"
	"image/jpeg"
	"net"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

func TestCurrentDesktopStrictSelection(t *testing.T) {
	if _, err := new(currentDesktopSource).Start(context.Background()); err == nil {
		t.Fatal("zero value enabled capture")
	}
	makePortal := func() *portalRemoteDesktopSession {
		return &portalRemoteDesktopSession{closed: make(chan struct{}), devices: 3, streamID: 5, streamWidth: 1600, streamHeight: 1000, streams: []portalStream{
			{NodeID: 5, Properties: portalOptions(map[string]any{"source_type": uint32(1), "pipewire-serial": uint64(7)})},
		}}
	}
	if serial, ok := currentSelection(makePortal()); !ok || serial != 7 {
		t.Fatal("single monitor refused")
	}
	for _, change := range []func(*portalRemoteDesktopSession){
		func(p *portalRemoteDesktopSession) { p.devices = 1 },
		func(p *portalRemoteDesktopSession) { p.streams = nil },
		func(p *portalRemoteDesktopSession) { p.streams = append(p.streams, p.streams[0]) },
		func(p *portalRemoteDesktopSession) { p.streams[0].NodeID++ },
		func(p *portalRemoteDesktopSession) { delete(p.streams[0].Properties, "pipewire-serial") },
		func(p *portalRemoteDesktopSession) {
			p.streams[0].Properties["source_type"] = dbus.MakeVariant(uint32(2))
		},
		func(p *portalRemoteDesktopSession) { p.streamWidth = 0 },
		func(p *portalRemoteDesktopSession) { close(p.closed) },
	} {
		p := makePortal()
		change(p)
		if _, ok := currentSelection(p); ok {
			t.Fatal("unsafe or unverified stream accepted")
		}
	}
}

const testPortalPath = dbus.ObjectPath("/org/freedesktop/portal/desktop/session/cwc_fixture")

// The only display in this opt-in test is a generated video color bar.
// The isolated bus owns a fake portal. No compositor is opened by this test.
type currentPortalStub struct {
	conn       *dbus.Conn
	id         uint32
	serial     uint64
	deny       bool
	mu         sync.Mutex
	files      []*os.File
	events     chan string
	awaitStart chan struct{}
}

func (f *currentPortalStub) response(options map[string]dbus.Variant, code uint32, results map[string]any) (dbus.ObjectPath, *dbus.Error) {
	token, _ := options["handle_token"].Value().(string)
	path := dbus.ObjectPath("/org/freedesktop/portal/desktop/request/" + token)
	if err := f.conn.Emit(path, requestIF+".Response", code, portalOptions(results)); err != nil {
		return "", dbus.MakeFailedError(err)
	}
	return path, nil
}

func (f *currentPortalStub) CreateSession(opts map[string]dbus.Variant) (dbus.ObjectPath, *dbus.Error) {
	return f.response(opts, 0, map[string]any{"session_handle": string(testPortalPath)})
}
func (f *currentPortalStub) SelectDevices(session dbus.ObjectPath, opts map[string]dbus.Variant) (dbus.ObjectPath, *dbus.Error) {
	if session != testPortalPath || len(opts) != 2 || opts["types"].Value() != uint32(3) {
		return f.response(opts, 2, nil)
	}
	return f.response(opts, 0, nil)
}
func (f *currentPortalStub) SelectSources(session dbus.ObjectPath, opts map[string]dbus.Variant) (dbus.ObjectPath, *dbus.Error) {
	if session != testPortalPath || len(opts) != 4 || opts["types"].Value() != uint32(1) || opts["multiple"].Value() != false {
		return f.response(opts, 2, nil)
	}
	return f.response(opts, 0, nil)
}
func (f *currentPortalStub) Start(session dbus.ObjectPath, parent string, opts map[string]dbus.Variant) (dbus.ObjectPath, *dbus.Error) {
	f.mu.Lock()
	observed := f.awaitStart
	f.awaitStart = nil
	f.mu.Unlock()
	if observed != nil {
		close(observed)
		return dbus.ObjectPath("/org/freedesktop/portal/desktop/request/waiting"), nil
	}
	if session != testPortalPath || f.deny {
		return f.response(opts, 1, nil)
	}
	return f.response(opts, 0, map[string]any{
		"devices": uint32(3),
		"streams": []portalStream{{NodeID: f.id, Properties: portalOptions(map[string]any{
			"source_type": uint32(1), "pipewire-serial": f.serial, "size": struct{ W, H int32 }{1600, 1000},
		})}},
	})
}

func (f *currentPortalStub) OpenPipeWireRemote(session dbus.ObjectPath, opts map[string]dbus.Variant) (dbus.UnixFD, *dbus.Error) {
	if session != testPortalPath || len(opts) != 0 {
		return 0, dbus.MakeFailedError(errCurrentDesktop)
	}
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: "/run/test/pipewire-0", Net: "unix"})
	if err != nil {
		return 0, dbus.MakeFailedError(err)
	}
	defer c.Close()
	file, err := c.File()
	if err != nil {
		return 0, dbus.MakeFailedError(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.files = append(f.files, file)
	return dbus.UnixFD(file.Fd()), nil
}

func (f *currentPortalStub) NotifyPointerMotionAbsolute(session dbus.ObjectPath, _ map[string]dbus.Variant, id uint32, x, y float64) *dbus.Error {
	if id != f.id || session != testPortalPath {
		return dbus.MakeFailedError(errCurrentDesktop)
	}
	f.events <- fmt.Sprintf("pointer %.0f %.0f", x, y)
	return nil
}
func (f *currentPortalStub) NotifyPointerButton(session dbus.ObjectPath, _ map[string]dbus.Variant, button int32, down uint32) *dbus.Error {
	if session != testPortalPath || button != 0x110 && button != 0x111 {
		return dbus.MakeFailedError(errCurrentDesktop)
	}
	name := "button"
	if button == 0x111 {
		name = "right"
	}
	f.events <- fmt.Sprintf("%s %d", name, down)
	return nil
}
func (f *currentPortalStub) NotifyPointerAxisDiscrete(session dbus.ObjectPath, _ map[string]dbus.Variant, axis uint32, steps int32) *dbus.Error {
	if session != testPortalPath || axis != 0 || steps != 1 && steps != -1 {
		return dbus.MakeFailedError(errCurrentDesktop)
	}
	f.events <- fmt.Sprintf("wheel %d", steps)
	return nil
}
func (f *currentPortalStub) NotifyKeyboardKeysym(session dbus.ObjectPath, _ map[string]dbus.Variant, sym int32, down uint32) *dbus.Error {
	if session != testPortalPath {
		return dbus.MakeFailedError(errCurrentDesktop)
	}
	switch sym {
	case 0xffe3:
		f.events <- fmt.Sprintf("ctrl %d", down)
	case 0xffe1:
		f.events <- fmt.Sprintf("shift %d", down)
	default:
		f.events <- fmt.Sprintf("key %c %d", sym, down)
	}
	return nil
}

func (f *currentPortalStub) Close() *dbus.Error { return nil }

func newPortalStub(t *testing.T, color string, deny bool) *currentPortalStub {
	t.Helper()
	c, err := dbus.Connect(os.Getenv("DBUS_SESSION_BUS_ADDRESS"))
	if err != nil {
		t.Fatal(err)
	}
	id, _ := strconv.ParseUint(os.Getenv(color+"_ID"), 10, 32)
	serial, _ := strconv.ParseUint(os.Getenv(color+"_SERIAL"), 10, 64)
	if id == 0 || serial == 0 {
		t.Fatal("no synthetic source")
	}
	f := &currentPortalStub{conn: c, id: uint32(id), serial: serial, deny: deny, events: make(chan string, 32)}
	t.Cleanup(func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, file := range f.files {
			file.Close()
		}
		c.Close()
	})
	for _, name := range []string{remoteDesktopIF, screenCastIF} {
		if err := c.Export(f, portalPath, name); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.Export(f, testPortalPath, sessionIF); err != nil {
		t.Fatal(err)
	}
	if r, err := c.RequestName(portalService, dbus.NameFlagDoNotQueue); err != nil || r != dbus.RequestNameReplyPrimaryOwner {
		t.Fatalf("fixture bus %v %v", r, err)
	}
	return f
}

func testDesktopSource(t *testing.T) *currentDesktopSource {
	t.Helper()
	engine, err := New(Config{Roots: []string{t.TempDir()}, StateDir: t.TempDir(), AllowComputerControl: true, KillSwitchPath: t.TempDir() + "/STOP"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = engine.Close() })
	return &currentDesktopSource{enabled: true, engine: engine}
}

func TestCurrentDesktopPortalFixture(t *testing.T) {
	if os.Getenv("CWC_CURRENT_DESKTOP_FIXTURE") != "1" {
		t.Skip("use scripts/test-current-desktop.sh for isolated PipeWire")
	}
	if os.Getenv("XDG_RUNTIME_DIR") != "/run/test" || os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "" || os.Getenv("DBUS_SESSION_BUS_ADDRESS") == "" {
		t.Fatal("private namespace required")
	}
	t.Setenv("XDG_SESSION_TYPE", "wayland")
	t.Run("declined", func(t *testing.T) {
		f := newPortalStub(t, "RED", true)
		s := testDesktopSource(t)
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		if _, err := s.Start(ctx); err == nil {
			t.Fatal("decline was ignored")
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(f.files) != 0 {
			t.Fatal("declined session acquired a stream")
		}
	})
	for _, color := range []string{"RED", "BLUE"} {
		t.Run(color, func(t *testing.T) {
			f := newPortalStub(t, color, false)
			s := testDesktopSource(t)
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			d, err := s.Start(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			if _, err := s.Start(ctx); err == nil {
				t.Fatal("second controller admitted")
			}
			if err := d.Input(ctx, currentDesktopInput{Op: "key", Key: "x"}); err == nil {
				t.Fatal("input before first frame")
			}
			raw, err := d.Frame(ctx)
			if err != nil {
				t.Fatal(err)
			}
			img, err := jpeg.Decode(bytes.NewReader(raw))
			if err != nil || img.Bounds().Dx() != 1280 || img.Bounds().Dy() != 800 {
				t.Fatalf("bad stream frame %v", err)
			}
			r, _, b, _ := img.At(60, 40).RGBA()
			if color == "RED" && r <= b || color == "BLUE" && b <= r {
				t.Fatal("wrong monitor")
			}
			if d.Input(ctx, currentDesktopInput{Op: "click", X: 1280, Y: 0}) == nil || d.Input(ctx, currentDesktopInput{Op: "key", Key: "Ctrl+V"}) == nil {
				t.Fatal("out-of-frame or unsupported event accepted")
			}
			if err = d.Input(ctx, currentDesktopInput{Op: "click", X: 640, Y: 400}); err != nil {
				t.Fatal(err)
			}
			if err = d.Input(ctx, currentDesktopInput{Op: "key", Key: "a"}); err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{"pointer 800 500", "button 1", "button 0", "key a 1", "key a 0"} {
				select {
				case got := <-f.events:
					if got != want {
						t.Fatalf("got %s, expected %s", got, want)
					}
				case <-ctx.Done():
					t.Fatal("missing portal event")
				}
			}
			if color == "RED" {
				if err = f.conn.Emit(testPortalPath, sessionIF+".Closed", map[string]dbus.Variant{}); err != nil {
					t.Fatal(err)
				}
			} else {
				cancel()
			}
			select {
			case <-d.done:
			case <-time.After(3 * time.Second):
				t.Fatal("source survived revocation")
			}
			if _, err = d.Frame(context.Background()); err == nil || d.Input(context.Background(), currentDesktopInput{Op: "key", Key: "x"}) == nil {
				t.Fatal("event survived revocation")
			}
		})
	}
	t.Run("bad-serial", func(t *testing.T) {
		t.Setenv("RED_SERIAL", "982173264")
		newPortalStub(t, "RED", false)
		s := testDesktopSource(t)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		d, err := s.Start(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		if raw, err := d.Frame(ctx); err == nil || len(raw) != 0 {
			t.Fatal("unknown serial fell back to another screen")
		}
	})
	for _, stop := range []string{"local-stop", "idle"} {
		t.Run(stop, func(t *testing.T) {
			newPortalStub(t, "BLUE", false)
			s := testDesktopSource(t)
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			if d, err := (&currentDesktopSource{engine: s.engine}).Start(ctx); err == nil {
				d.Close()
				t.Fatal("ordinary Computer Use implicitly enabled current desktop")
			}
			d, err := s.Start(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			if _, err := d.Frame(ctx); err != nil {
				t.Fatal(err)
			}
			if stop == "local-stop" {
				if err := os.WriteFile(s.engine.cfg.KillSwitchPath, []byte("stop"), 0600); err != nil {
					t.Fatal(err)
				}
			} else {
				time.Sleep(2200 * time.Millisecond)
				if d.Input(ctx, currentDesktopInput{Op: "key", Key: "b"}) == nil {
					t.Fatal("input accepted on stale screen")
				}
			}
			select {
			case <-d.done:
			case <-time.After(5 * time.Second):
				t.Fatal("did not tear down helper")
			}
			if raw, err := d.Frame(ctx); err == nil || len(raw) != 0 {
				t.Fatal("cached frame available after exit")
			}
		})
	}
}

func TestCurrentDesktopBalancedRelease(t *testing.T) {
	released := 0
	if balancedDesktopInput(func() error { return context.Canceled }, func(ctx context.Context) error {
		if _, ok := ctx.Deadline(); !ok || ctx.Err() != nil {
			t.Fatal("release must be live and bounded")
		}
		released++
		return nil
	}) != context.Canceled || released != 1 {
		t.Fatal("failed gesture was not released")
	}
}

func TestCurrentDesktopShortcutUnwindsOnFailure(t *testing.T) {
	for _, failed := range []int{1, 2, 3} {
		var events []int
		err := currentDesktopShortcut(t.Context(), "ctrl+shift+z", func(ctx context.Context, sym uint32, down bool) error {
			event := int(sym)
			if !down {
				if _, bounded := ctx.Deadline(); !bounded || ctx.Err() != nil {
					t.Fatal("modifier release not bounded")
				}
				event = -event
			}
			events = append(events, event)
			if len(events) == failed {
				return context.Canceled
			}
			return nil
		})
		if err != context.Canceled || len(events) != 2*failed {
			t.Fatal("missing releases", events)
		}
		for i := range failed {
			if events[i] != -events[len(events)-1-i] {
				t.Fatal("unexpected release order", events)
			}
		}
	}
	for _, invalid := range []string{"ctrl", "super", "ctrl+shift", "ctrl+alt+delete", "ctrl+a+z"} {
		if currentDesktopShortcut(t.Context(), invalid, func(context.Context, uint32, bool) error {
			t.Fatal("sent partial shortcut", invalid)
			return nil
		}) == nil {
			t.Fatal("invalid shortcut accepted")
		}
	}
}
