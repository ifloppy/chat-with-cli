//go:build linux && !android

package engine

import (
	"bytes"
	"context"
	"errors"
	"image/jpeg"
	"io"
	"mime/multipart"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/godbus/dbus/v5"
	"github.com/ifloppy/chat-with-cli/internal/ownerdesktop"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
	"golang.org/x/sys/unix"
)

// Device-side owner transport only. No MCP or invitation can register a
// stream. Cancel the signed session on revocation; no credentials enter here.
type currentDesktopSource struct {
	enabled bool // explicit per-device opt-in; never derived from a profile
	engine  *Engine
	inUse   sync.Mutex
}

var errCurrentDesktop = errors.New("current desktop unavailable or permission withdrawn")

// Start creates a new, non-restored consent session. Never borrow the MCP
// client's portal session or fall back to another capture/input backend.
func (s *currentDesktopSource) Start(parent context.Context) (*currentDesktop, error) {
	if s == nil || !s.enabled || s.engine == nil || !s.engine.cfg.AllowComputerControl ||
		strings.TrimSpace(s.engine.cfg.KillSwitchPath) == "" || parent == nil || parent.Err() != nil || os.Getuid() == 0 ||
		os.Getenv("XDG_SESSION_TYPE") != "wayland" || !s.inUse.TryLock() {
		return nil, errCurrentDesktop
	}
	owner, release := s.engine.WorkbenchContext(parent)
	ctx, cancel := context.WithTimeout(owner, 5*time.Minute)
	d := &currentDesktop{ctx: ctx, cancel: cancel, done: make(chan struct{}), frames: make(chan selectedFrame, 1)}
	ok := false
	defer func() {
		if !ok {
			cancel()
			release()
			if d.p != nil {
				d.p.close()
			}
			if d.conn != nil {
				_ = d.conn.Close()
			}
			s.inUse.Unlock()
		}
	}()
	// Do not discover another desktop if the launcher's bus is missing.
	address := os.Getenv("DBUS_SESSION_BUS_ADDRESS")
	if ctx.Err() != nil || !strings.HasPrefix(address, "unix:") || strings.Contains(address, ";") {
		return nil, errCurrentDesktop
	}
	conn, err := dbus.Connect(address)
	if err != nil {
		return nil, errCurrentDesktop
	}
	d.conn = conn
	if !conn.SupportsUnixFDs() {
		return nil, errCurrentDesktop
	}
	p, err := newPortalRemoteDesktopSession(ctx, conn, 0, "")
	if err != nil {
		return nil, errCurrentDesktop
	}
	d.p = p
	serial, okSelection := currentSelection(p)
	if !okSelection {
		return nil, errCurrentDesktop
	}
	d.width, d.height = currentDimensions(p.streamWidth, p.streamHeight)
	fd, err := portalPipeWire(ctx, p)
	if err != nil {
		return nil, errCurrentDesktop
	}
	defer fd.Close()
	if p.isClosed() || ctx.Err() != nil {
		return nil, errCurrentDesktop
	}
	cmd := selectedScreenCommand(ctx, fd, serial, d.width, d.height)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, errCurrentDesktop
	}
	if err = cmd.Start(); err != nil {
		return nil, errCurrentDesktop
	}
	ok = true
	d.lease = time.AfterFunc(6*time.Second, cancel)
	go func() {
		select {
		case <-p.closed:
		case <-conn.Context().Done():
		case <-ctx.Done():
		}
		cancel()
	}()
	go func() {
		d.receive(out)
		cancel()
		release()
		d.lease.Stop()
		_ = cmd.Wait()
		p.close()
		_ = conn.Close()
		s.inUse.Unlock()
		close(d.done)
	}()
	return d, nil
}

// Require one monitor, keyboard and pointer in the same Start response.
// A missing stable serial is not a reason to target a reusable node ID.
func currentSelection(p *portalRemoteDesktopSession) (uint64, bool) {
	if p.isClosed() || p.devices != 3 || len(p.streams) != 1 || p.streamID == 0 ||
		p.streamWidth < 2 || p.streamHeight < 2 || p.streamWidth > 32768 || p.streamHeight > 32768 {
		return 0, false
	}
	stream := p.streams[0]
	kind, _ := stream.Properties["source_type"].Value().(uint32)
	serial, _ := stream.Properties["pipewire-serial"].Value().(uint64)
	return serial, stream.NodeID == p.streamID && kind == 1 && serial != 0
}

func currentDimensions(w, h int) (int, int) {
	if w > 1280 {
		h = h * 1280 / w
		w = 1280
	}
	if h > 800 {
		w = w * 800 / h
		h = 800
	}
	return max(2, w&^1), max(2, h&^1)
}

func portalPipeWire(ctx context.Context, p *portalRemoteDesktopSession) (*os.File, error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	var fd dbus.UnixFD
	err := p.conn.Object(portalService, portalPath).CallWithContext(ctx, screenCastIF+".OpenPipeWireRemote", 0, p.session, emptyPortalOptions()).Store(&fd)
	if err != nil || fd < 0 {
		return nil, errCurrentDesktop
	}
	unix.CloseOnExec(int(fd))
	file := os.NewFile(uintptr(fd), "cwc-selected-screen")
	peer, err := unix.Getpeername(int(fd))
	if _, ok := peer.(*unix.SockaddrUnix); err != nil || !ok {
		_ = file.Close()
		return nil, errCurrentDesktop
	}
	return file, nil
}

// The media helper gets only the portal FD, never a desktop bus, a display,
// the default PipeWire socket, credentials, user files or network access.
func selectedScreenCommand(ctx context.Context, fd *os.File, serial uint64, w, h int) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "/usr/bin/bwrap", "--unshare-all", "--unshare-user", "--disable-userns", "--assert-userns-disabled",
		"--die-with-parent", "--new-session", "--cap-drop", "ALL", "--clearenv",
		"--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib", "/lib64",
		"--dev", "/dev", "--proc", "/proc", "--size", "33554432", "--tmpfs", "/tmp", "--chdir", "/tmp",
		"--setenv", "PATH", "/usr/bin", "--setenv", "HOME", "/tmp", "--setenv", "GST_REGISTRY", "/tmp/registry.bin",
		"--", "/usr/bin/gst-launch-1.0", "-q", "pipewiresrc", "fd=3", "target-object="+strconv.FormatUint(serial, 10),
		"stream-properties=props,node.dont-reconnect=true,node.dont-fallback=true",
		"!", "videorate", "max-rate=4", "drop-only=true", "!", "videoscale", "add-borders=false", "!", "videoconvert",
		"!", "video/x-raw,format=I420,width="+strconv.Itoa(w)+",height="+strconv.Itoa(h)+",pixel-aspect-ratio=1/1",
		"!", "jpegenc", "quality=65", "!", "multipartmux", "boundary=cwcframe", "!", "fdsink", "fd=1", "sync=false")
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/bin", "LANG=C"}
	cmd.ExtraFiles = []*os.File{fd}
	return cmd
}

type selectedFrame struct {
	jpeg []byte
	at   time.Time
}

type currentDesktop struct {
	ctx           context.Context
	cancel        context.CancelFunc
	conn          *dbus.Conn
	p             *portalRemoteDesktopSession
	width, height int
	lease         *time.Timer
	done          chan struct{}
	frames        chan selectedFrame
	mu            sync.Mutex
	lastFrame     time.Time
}

func (d *currentDesktop) receive(stream io.Reader) {
	reader := multipart.NewReader(stream, "cwcframe")
	for d.ctx.Err() == nil {
		part, err := reader.NextPart()
		if err != nil || part.Header.Get("Content-Type") != "image/jpeg" {
			return
		}
		size, err := strconv.Atoi(part.Header.Get("Content-Length"))
		if err != nil || size <= 0 || size > 1<<20 {
			return
		}
		frame := make([]byte, size)
		if _, err = io.ReadFull(part, frame); err != nil {
			return
		}
		info, err := jpeg.DecodeConfig(bytes.NewReader(frame))
		if err != nil || info.Width != d.width || info.Height != d.height {
			return
		}
		select {
		case <-d.frames:
		default:
		}
		select {
		case d.frames <- selectedFrame{frame, time.Now()}:
		case <-d.ctx.Done():
			return
		}
	}
}

func (d *currentDesktop) live() bool {
	return d != nil && d.ctx.Err() == nil && !d.p.isClosed() && d.conn.Connected()
}

func (d *currentDesktop) Frame(ctx context.Context) ([]byte, error) {
	if !d.live() || ctx.Err() != nil {
		return nil, errCurrentDesktop
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-d.ctx.Done():
		return nil, errCurrentDesktop
	case frame := <-d.frames:
		d.mu.Lock()
		defer d.mu.Unlock()
		if !d.live() || ctx.Err() != nil || time.Since(frame.at) > 2*time.Second {
			return nil, errCurrentDesktop
		}
		d.lastFrame = frame.at
		d.lease.Reset(6 * time.Second)
		return frame.jpeg, nil
	}
}

type currentDesktopInput = ownerdesktop.Input

func (d *currentDesktop) Done() <-chan struct{} { return d.done }

// The owner controller uses the same portal session for every operation.
// Both owner transports require a fresh selection.
func (s *currentDesktopSource) openDevice(ctx context.Context) (ownerdesktop.Device, error) {
	d, err := s.Start(ctx)
	if err != nil {
		return nil, err
	}
	return d, nil
}

// Input never renews the lease. A stalled or unseen screen cannot accept
// events. Coordinates are relative to the selected stream, not the workspace.
func (d *currentDesktop) Input(parent context.Context, in currentDesktopInput) error {
	if !d.live() || parent.Err() != nil {
		return errCurrentDesktop
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.live() || time.Since(d.lastFrame) > 2*time.Second {
		return errCurrentDesktop
	}
	ctx, cancel := context.WithTimeout(parent, time.Second)
	defer cancel()
	stop := context.AfterFunc(d.ctx, cancel)
	defer stop()
	p := d.p
	var err error
	switch in.Op {
	case "click", "right", "move", "wheelUp", "wheelDown", "drag":
		onScreen := func(x, y int) bool { return x >= 0 && y >= 0 && x < d.width && y < d.height }
		if !onScreen(in.X, in.Y) || (in.Op == "drag" && !onScreen(in.X2, in.Y2)) {
			return errCurrentDesktop
		}
		move := func(px, py int) error {
			x, y := scalePortalPoint(px, py, d.width, d.height, p.streamWidth, p.streamHeight)
			return p.notify(ctx, "NotifyPointerMotionAbsolute", p.session, emptyPortalOptions(), p.streamID, x, y)
		}
		if err = move(in.X, in.Y); err != nil {
			break
		}
		switch in.Op {
		case "wheelUp", "wheelDown":
			delta := int32(1)
			if in.Op == "wheelUp" {
				delta = -1
			}
			err = p.notify(ctx, "NotifyPointerAxisDiscrete", p.session, emptyPortalOptions(), uint32(0), delta)
		case "click", "right", "drag":
			buttonName := "left"
			if in.Op == "right" {
				buttonName = "right"
			}
			button, _ := portalButtonCode(buttonName)
			err = balancedDesktopInput(func() error {
				if e := p.notify(ctx, "NotifyPointerButton", p.session, emptyPortalOptions(), button, uint32(1)); e != nil {
					return e
				}
				if in.Op == "drag" {
					for step := 1; step <= 4; step++ {
						if e := move(in.X+(in.X2-in.X)*step/4, in.Y+(in.Y2-in.Y)*step/4); e != nil {
							return e
						}
					}
				}
				return nil
			}, func(release context.Context) error {
				return p.notify(release, "NotifyPointerButton", p.session, emptyPortalOptions(), button, uint32(0))
			})
		}
	case "shortcut":
		err = currentDesktopShortcut(ctx, in.Key, p.keysym)
	case "key":
		var sym uint32
		switch in.Key {
		case "Enter", "Tab", "Escape", "BackSpace", "Delete", "Left", "Right", "Up", "Down", "Home", "End":
			sym, _ = namedKeysym(in.Key)
		default:
			r := []rune(in.Key)
			if len(r) != 1 || !unicode.IsPrint(r[0]) {
				return errCurrentDesktop
			}
			sym = runeKeysym(r[0])
		}
		err = balancedDesktopInput(func() error { return p.keysym(ctx, sym, true) }, func(release context.Context) error { return p.keysym(release, sym, false) })
	default:
		return errCurrentDesktop
	}
	if err != nil || !d.live() {
		d.cancel()
		return errCurrentDesktop
	}
	return nil
}

// A chord is atomic from the browser's perspective. Resolve everything
// before pressing any key, then unwind attempted presses in reverse order
// even on cancellation or a failed modifier acknowledgement.
func currentDesktopShortcut(ctx context.Context, key string, emit func(context.Context, uint32, bool) error) error {
	if !protocol.ValidDesktopShortcut(key) {
		return errCurrentDesktop
	}
	var syms []uint32
	for _, name := range strings.Split(key, "+") {
		sym, ok := namedKeysym(name)
		if !ok {
			return errCurrentDesktop
		}
		syms = append(syms, sym)
	}
	var stroke func(int) error
	stroke = func(i int) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return balancedDesktopInput(func() error {
			if err := emit(ctx, syms[i], true); err != nil {
				return err
			}
			if i+1 < len(syms) {
				return stroke(i + 1)
			}
			return nil
		}, func(release context.Context) error { return emit(release, syms[i], false) })
	}
	return stroke(0)
}

// Never expose a separate "down" request. If cancellation races an uncertain
// press, the only operation allowed after cancellation is this bounded release
// on the same Portal session. Closing the session also ends input ownership.
func balancedDesktopInput(press func() error, release func(context.Context) error) error {
	err := press()
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	if end := release(ctx); err == nil {
		err = end
	}
	return err
}

func (d *currentDesktop) Close() {
	if d != nil {
		d.cancel()
		<-d.done
	}
}
