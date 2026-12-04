//go:build windows

package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"runtime"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	winUser                     = windows.NewLazySystemDLL("user32.dll")
	winGDI                      = windows.NewLazySystemDLL("gdi32.dll")
	winGetMetrics               = winUser.NewProc("GetSystemMetrics")
	winGetDC                    = winUser.NewProc("GetDC")
	winReleaseDC                = winUser.NewProc("ReleaseDC")
	winOpenInputDesktop         = winUser.NewProc("OpenInputDesktop")
	winCloseDesktop             = winUser.NewProc("CloseDesktop")
	winGetThreadDesktop         = winUser.NewProc("GetThreadDesktop")
	winGetUserObjectInformation = winUser.NewProc("GetUserObjectInformationW")
	winGetProcessWindowStation  = winUser.NewProc("GetProcessWindowStation")
	winSetDPI                   = winUser.NewProc("SetThreadDpiAwarenessContext")
	winSetCursor                = winUser.NewProc("SetCursorPos")
	winSendInput                = winUser.NewProc("SendInput")
	winCreateDC                 = winGDI.NewProc("CreateCompatibleDC")
	winDeleteDC                 = winGDI.NewProc("DeleteDC")
	winCreateDIB                = winGDI.NewProc("CreateDIBSection")
	winSelectObject             = winGDI.NewProc("SelectObject")
	winDeleteObject             = winGDI.NewProc("DeleteObject")
	winBitBlt                   = winGDI.NewProc("BitBlt")
	winGDIFlush                 = winGDI.NewProc("GdiFlush")
)

func winCallError(name string, err error) error {
	if err == nil || errors.Is(err, windows.ERROR_SUCCESS) {
		return fmt.Errorf("%s failed (desktop unavailable or access denied)", name)
	}
	return fmt.Errorf("%s: %w", name, err)
}

// Never switch desktops or elevate. A scheduled Agent must run in the current
// user's interactive desktop; locked, secure and service desktops fail closed.
func winDesktopName(h uintptr) (string, error) {
	var buf [256]uint16
	var needed uint32
	ok, _, err := winGetUserObjectInformation.Call(h, 2, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)*2), uintptr(unsafe.Pointer(&needed)))
	if ok == 0 {
		return "", winCallError("GetUserObjectInformationW", err)
	}
	return windows.UTF16ToString(buf[:]), nil
}
func winInteractiveDesktop() error {
	station, _, err := winGetProcessWindowStation.Call()
	if station == 0 {
		return winCallError("GetProcessWindowStation", err)
	}
	var flags struct{ Inherit, Reserved, Flags uint32 }
	var needed uint32
	ok, _, err := winGetUserObjectInformation.Call(station, 1, uintptr(unsafe.Pointer(&flags)), unsafe.Sizeof(flags), uintptr(unsafe.Pointer(&needed)))
	if ok == 0 {
		return winCallError("GetUserObjectInformationW", err)
	}
	if flags.Flags&1 == 0 {
		return errors.New("Windows Agent is not in an interactive window station")
	}
	input, _, err := winOpenInputDesktop.Call(0, 0, 1)
	if input == 0 {
		return winCallError("OpenInputDesktop (unlock the interactive Windows session)", err)
	}
	defer winCloseDesktop.Call(input)
	current, _, err := winGetThreadDesktop.Call(uintptr(windows.GetCurrentThreadId()))
	if current == 0 {
		return winCallError("GetThreadDesktop", err)
	}
	a, err := winDesktopName(input)
	if err != nil {
		return err
	}
	b, err := winDesktopName(current)
	if err != nil {
		return err
	}
	if !strings.EqualFold(a, b) || !strings.EqualFold(a, "Default") {
		return errors.New("Windows input desktop is locked, secure, or different from the Agent desktop")
	}
	return nil
}
func winOnDesktop(ctx context.Context, fn func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := winInteractiveDesktop(); err != nil {
		return err
	}
	// Use physical pixels even on mixed-DPI displays.
	if err := winSetDPI.Find(); err == nil {
		previous, _, _ := winSetDPI.Call(^uintptr(3)) // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 (-4)
		if previous != 0 {
			defer winSetDPI.Call(previous)
		}
	}
	return fn()
}
func (e *Engine) nativeComputerInfo() *ComputerInfoOutput {
	out := &ComputerInfoOutput{ScreenAllowed: e.cfg.AllowScreen, ControlAllowed: e.cfg.AllowComputerControl, AccessibilityAllowed: e.cfg.AllowAccessibility, SessionType: "windows", Desktop: "Win32", ComputerPersistMode: e.cfg.ComputerPersistMode}
	if err := winOnDesktop(context.Background(), func() error { return nil }); err == nil {
		out.ScreenshotBackend = "win32-gdi"
		out.InputBackend = "win32-sendinput"
		out.ScreenAvailable = true
		out.InputAvailable = true
	} else {
		out.DesktopError = err.Error()
	}
	return out
}
func winMetric(i uintptr) int { v, _, _ := winGetMetrics.Call(i); return int(int32(v)) }
func winVirtualScreen() (x, y, w, h int) {
	return winMetric(76), winMetric(77), winMetric(78), winMetric(79)
}

type winBitmapHeader struct {
	Size                   uint32
	Width, Height          int32
	Planes, Bits           uint16
	Compression, ImageSize uint32
	XPels, YPels           int32
	Colors, Important      uint32
}

func winCapture() (*image.RGBA, error) {
	x, y, w, h := winVirtualScreen()
	if w <= 0 || h <= 0 || int64(w)*int64(h) > 32*1024*1024 {
		return nil, fmt.Errorf("unsupported Windows virtual desktop dimensions %dx%d", w, h)
	}
	screen, _, err := winGetDC.Call(0)
	if screen == 0 {
		return nil, winCallError("GetDC", err)
	}
	defer winReleaseDC.Call(0, screen)
	mem, _, err := winCreateDC.Call(screen)
	if mem == 0 {
		return nil, winCallError("CreateCompatibleDC", err)
	}
	defer winDeleteDC.Call(mem)
	header := winBitmapHeader{Size: 40, Width: int32(w), Height: -int32(h), Planes: 1, Bits: 32}
	var pixels unsafe.Pointer
	bitmap, _, err := winCreateDIB.Call(screen, uintptr(unsafe.Pointer(&header)), 0, uintptr(unsafe.Pointer(&pixels)), 0, 0)
	if bitmap == 0 {
		return nil, winCallError("CreateDIBSection", err)
	}
	defer winDeleteObject.Call(bitmap)
	if pixels == nil {
		return nil, errors.New("CreateDIBSection returned no pixel buffer")
	}
	prev, _, err := winSelectObject.Call(mem, bitmap)
	if prev == 0 || prev == ^uintptr(0) {
		return nil, winCallError("SelectObject", err)
	}
	defer winSelectObject.Call(mem, prev)
	ok, _, err := winBitBlt.Call(mem, 0, 0, uintptr(w), uintptr(h), screen, uintptr(int32(x)), uintptr(int32(y)), 0x40cc0020)
	if ok == 0 {
		return nil, winCallError("BitBlt", err)
	}
	if ok, _, err := winGDIFlush.Call(); ok == 0 {
		return nil, winCallError("GdiFlush", err)
	}
	if err := winInteractiveDesktop(); err != nil {
		return nil, err
	}
	src := unsafe.Slice((*byte)(pixels), w*h*4)
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for i := 0; i < len(src); i += 4 {
		img.Pix[i], img.Pix[i+1], img.Pix[i+2], img.Pix[i+3] = src[i+2], src[i+1], src[i], 255
	}
	return img, nil
}
func (e *Engine) nativeScreenshot(ctx context.Context, in ComputerScreenshotInput) (out ComputerScreenshotOutput, handled bool, err error) {
	if in.Crop != nil || in.ResizeWidth != 0 || in.ResizeHeight != 0 || in.Stretch {
		return out, true, errors.New("crop/resize are Android-only")
	}
	format := strings.ToLower(strings.TrimSpace(in.Format))
	if format == "" {
		format = "png"
	}
	if format != "png" && format != "jpg" && format != "jpeg" {
		return out, true, fmt.Errorf("unsupported screenshot format %q", in.Format)
	}
	quality := in.JPEGQuality
	if quality == 0 {
		quality = 85
	}
	if quality < 1 || quality > 100 {
		return out, true, errors.New("jpeg_quality must be between 1 and 100")
	}
	err = winOnDesktop(ctx, func() error {
		img, err := winCapture()
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		var buf bytes.Buffer
		mime := "image/png"
		if format == "png" {
			err = png.Encode(&buf, img)
		} else {
			mime = "image/jpeg"
			err = jpeg.Encode(&buf, img, &jpeg.Options{Quality: quality})
		}
		if err != nil {
			return err
		}
		if buf.Len() > maxScreenshotBytes {
			return errors.New("Windows screenshot exceeds size limit; use JPEG")
		}
		out = ComputerScreenshotOutput{MIMEType: mime, Data: buf.Bytes(), Width: img.Bounds().Dx(), Height: img.Bounds().Dy()}
		return nil
	})
	return out, true, err
}

type winMouseInput struct {
	X, Y              int32
	Data, Flags, Time uint32
	Extra             uintptr
}
type winKeyboardInput struct {
	VK, Scan    uint16
	Flags, Time uint32
	Extra       uintptr
}
type winInput struct {
	Type uint32
	Data winMouseInput
}

func winMouse(flags, data uint32) winInput {
	return winInput{Data: winMouseInput{Flags: flags, Data: data}}
}
func winKey(vk, scan uint16, flags uint32) winInput {
	in := winInput{Type: 1}
	*(*winKeyboardInput)(unsafe.Pointer(&in.Data)) = winKeyboardInput{VK: vk, Scan: scan, Flags: flags}
	return in
}
func winInject(inputs []winInput) error {
	if len(inputs) == 0 {
		return nil
	}
	n, _, err := winSendInput.Call(uintptr(len(inputs)), uintptr(unsafe.Pointer(&inputs[0])), unsafe.Sizeof(inputs[0]))
	runtime.KeepAlive(inputs)
	if n != uintptr(len(inputs)) {
		// SendInput may insert a prefix only. Release any keys or buttons in
		// that prefix whose matching up event was not sent, on the same desktop.
		if n > 0 && n < uintptr(len(inputs)) && winInteractiveDesktop() == nil {
			if release := winReleasePrefix(inputs[:n]); len(release) > 0 {
				winSendInput.Call(uintptr(len(release)), uintptr(unsafe.Pointer(&release[0])), unsafe.Sizeof(release[0]))
				runtime.KeepAlive(release)
			}
		}
		return fmt.Errorf("SendInput inserted %d/%d events: %w (Windows UIPI may block elevated applications)", n, len(inputs), winCallError("SendInput", err))
	}
	return nil
}

// winReleasePrefix balances only down events inserted by this request.
func winReleasePrefix(inputs []winInput) []winInput {
	type key struct {
		typ         uint32
		vk, scan    uint16
		flags, data uint32
	}
	var order []key
	down := map[key]winInput{}
	for _, in := range inputs {
		if in.Type == 1 {
			k := *(*winKeyboardInput)(unsafe.Pointer(&in.Data))
			id := key{typ: 1, vk: k.VK, scan: k.Scan, flags: k.Flags &^ 2}
			if k.Flags&2 != 0 {
				delete(down, id)
				continue
			}
			if _, exists := down[id]; !exists {
				order = append(order, id)
			}
			down[id] = winKey(k.VK, k.Scan, k.Flags|2)
			continue
		}
		switch in.Data.Flags {
		case 2, 8, 32, 128:
			id := key{flags: in.Data.Flags, data: in.Data.Data}
			if _, exists := down[id]; !exists {
				order = append(order, id)
			}
			down[id] = winMouse(in.Data.Flags<<1, in.Data.Data)
		case 4, 16, 64, 256:
			delete(down, key{flags: in.Data.Flags >> 1, data: in.Data.Data})
		}
	}
	var out []winInput
	for i := len(order) - 1; i >= 0; i-- {
		if release, exists := down[order[i]]; exists {
			out = append(out, release)
			delete(down, order[i])
		}
	}
	return out
}

func (e *Engine) winControl(ctx context.Context, fn func() error) (bool, error) {
	if !e.cfg.AllowComputerControl {
		return true, errors.New("computer control is disabled; start with --allow-computer-use")
	}
	e.computerMu.Lock()
	defer e.computerMu.Unlock()
	return true, winOnDesktop(ctx, fn)
}
func (e *Engine) nativeComputerMove(ctx context.Context, in ComputerMoveInput) (bool, error) {
	return e.winControl(ctx, func() error {
		if in.FrameID != "" || (in.Space != "" && in.Space != "screen" && in.Space != "image") {
			return errors.New("Windows move accepts virtual screenshot pixel coordinates only")
		}
		x, y, w, h := winVirtualScreen()
		if in.X < 0 || in.Y < 0 || in.X >= w || in.Y >= h {
			return errors.New("pointer is outside the Windows virtual desktop screenshot")
		}
		ok, _, err := winSetCursor.Call(uintptr(int32(x+in.X)), uintptr(int32(y+in.Y)))
		if ok == 0 {
			return winCallError("SetCursorPos", err)
		}
		return nil
	})
}
func (e *Engine) nativeComputerClick(ctx context.Context, in ComputerClickInput) (bool, error) {
	return e.winControl(ctx, func() error {
		button, err := mouseButton(in.Button)
		if err != nil {
			return err
		}
		clicks := in.Clicks
		if clicks <= 0 {
			clicks = 1
		}
		if clicks > 5 {
			return errors.New("clicks must be between 1 and 5")
		}
		var down, up, data uint32
		switch button {
		case "1":
			down, up = 2, 4
		case "2":
			down, up = 32, 64
		case "3":
			down, up = 8, 16
		case "8":
			down, up, data = 128, 256, 1
		case "9":
			down, up, data = 128, 256, 2
		}
		var events []winInput
		for range clicks {
			events = append(events, winMouse(down, data), winMouse(up, data))
		}
		return winInject(events)
	})
}
func (e *Engine) nativeComputerScroll(ctx context.Context, in ComputerScrollInput) (bool, error) {
	return e.winControl(ctx, func() error {
		if in.DX < -50 || in.DX > 50 || in.DY < -50 || in.DY > 50 {
			return errors.New("scroll magnitude must be <= 50")
		}
		var events []winInput
		if in.DY != 0 {
			events = append(events, winMouse(0x800, uint32(int32(-120*in.DY))))
		}
		if in.DX != 0 {
			events = append(events, winMouse(0x1000, uint32(int32(120*in.DX))))
		}
		return winInject(events)
	})
}
func (e *Engine) nativeComputerType(ctx context.Context, in ComputerTypeInput) (bool, error) {
	return e.winControl(ctx, func() error {
		if len(in.Text) > 256*1024 || !utf8.ValidString(in.Text) || strings.ContainsRune(in.Text, 0) {
			return errors.New("text must be valid UTF-8 without NUL and at most 256 KiB")
		}
		if in.DelayMS < 0 || in.DelayMS > 1000 {
			return errors.New("delay_ms must be between 0 and 1000")
		}
		for i, r := range in.Text {
			if i > 0 && (in.DelayMS > 0 || i%64 == 0) {
				if err := winInteractiveDesktop(); err != nil {
					return err
				}
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			var events []winInput
			for _, u := range utf16.Encode([]rune{r}) {
				events = append(events, winKey(0, u, 4), winKey(0, u, 6))
			}
			if err := winInject(events); err != nil {
				return err
			}
			if in.DelayMS > 0 {
				timer := time.NewTimer(time.Duration(in.DelayMS) * time.Millisecond)
				select {
				case <-ctx.Done():
					timer.Stop()
					return ctx.Err()
				case <-timer.C:
				}
			}
		}
		return nil
	})
}
func winNamedKey(name string) (uint16, uint32, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	if len(name) == 1 {
		c := name[0]
		if c >= 'a' && c <= 'z' {
			return uint16(c - 'a' + 'A'), 0, true
		}
		if c >= '0' && c <= '9' {
			return uint16(c), 0, true
		}
	}
	m := map[string]uint16{"ctrl": 0x11, "control": 0x11, "shift": 0x10, "alt": 0x12, "super": 0x5b, "win": 0x5b, "meta": 0x5b, "return": 13, "enter": 13, "tab": 9, "escape": 27, "esc": 27, "backspace": 8, "space": 32, "capslock": 20, "delete": 46, "insert": 45, "home": 36, "end": 35, "pageup": 33, "pagedown": 34, "prior": 33, "next": 34, "left": 37, "up": 38, "right": 39, "down": 40, "print": 44, "printscreen": 44}
	if v, ok := m[name]; ok {
		var flags uint32
		if v >= 33 && v <= 46 || v == 0x5b {
			flags = 1
		}
		return v, flags, true
	}
	for i := 1; i <= 24; i++ {
		if name == fmt.Sprintf("f%d", i) {
			return uint16(0x6f + i), 0, true
		}
	}
	return 0, 0, false
}
func winKeyEvents(keys string) ([]winInput, error) {
	parts := strings.Split(keys, "+")
	if len(parts) > 8 {
		return nil, errors.New("too many keys in chord")
	}
	var events []winInput
	seen := map[uint16]bool{}
	for _, p := range parts {
		v, f, ok := winNamedKey(p)
		if !ok || seen[v] {
			return nil, fmt.Errorf("unsupported or duplicate Windows key %q", p)
		}
		seen[v] = true
		events = append(events, winKey(v, 0, f))
	}
	n := len(events)
	for i := n - 1; i >= 0; i-- {
		k := *(*winKeyboardInput)(unsafe.Pointer(&events[i].Data))
		events = append(events, winKey(k.VK, 0, k.Flags|2))
	}
	return events, nil
}
func (e *Engine) nativeComputerKey(ctx context.Context, in ComputerKeyInput) (bool, error) {
	return e.winControl(ctx, func() error {
		events, err := winKeyEvents(in.Keys)
		if err != nil {
			return err
		}
		return winInject(events)
	})
}
