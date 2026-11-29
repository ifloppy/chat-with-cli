package engine

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/protocol"
)

type androidComputer struct {
	mode, serial string
	run          func(context.Context, int, string, ...string) ([]byte, error)
	gate         chan struct{}
	frame        androidFrame
	pointer      *androidPointer
}

type androidGeometry struct {
	width, height, rotation int
}

type androidFrame struct {
	meta          ComputerFrame
	width, height int
	backend       string
	expires       time.Time
}

var androidSerial = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:\[\]%-]{0,127}$`)
var androidPackage = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$`)
var androidViewport = regexp.MustCompile(`displayId=0\b[^\n]*?orientation=([0-3])\b[^\n]*?logicalFrame=\[0,\s*0,\s*([0-9]+),\s*([0-9]+)\]`)

func newAndroidComputer(mode, serial string) (*androidComputer, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = "auto"
	}
	if mode != "auto" && mode != "root" && mode != "adb" {
		return nil, errors.New("Android backend must be auto, root, or adb")
	}
	if (serial != "" && !androidSerial.MatchString(serial)) || (mode == "adb" && serial == "") {
		return nil, errors.New("ADB requires a valid explicit serial")
	}
	return &androidComputer{mode: mode, serial: serial, gate: make(chan struct{}, 1), run: runAndroidCommand}, nil
}

func runAndroidCommand(ctx context.Context, limit int, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = time.Second
	out := &imageBuffer{limit: limit}
	cmd.Stdout = out
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// Shell arguments and stderr can include text being entered.
		return nil, fmt.Errorf("Android command failed: %w", err)
	}
	return out.buffer.Bytes(), nil
}

func androidShellArg(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

func (a *androidComputer) shell(ctx context.Context, backend string, limit int, args ...string) ([]byte, error) {
	quoted := make([]string, len(args))
	for i, arg := range args {
		quoted[i] = androidShellArg(arg)
	}
	command := strings.Join(quoted, " ")
	if backend == "adb" {
		// A numeric host makes ADB use its remote-server path. If the
		// existing loopback server is absent, ADB fails instead of starting it.
		return a.run(ctx, limit, "adb", "-H", "127.0.0.1", "-P", "5037", "-s", a.serial, "shell", "-T", command)
	}
	return a.run(ctx, limit, "su", "-c", command)
}

func (a *androidComputer) backend(ctx context.Context) (string, error) {
	if a.mode != "adb" {
		probe, cancel := context.WithTimeout(ctx, 3*time.Second)
		out, err := a.shell(probe, "root", 128, "/system/bin/id", "-u")
		cancel()
		if err == nil && strings.TrimSpace(string(out)) == "0" {
			return "root", nil
		}
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if a.mode == "root" || a.serial == "" {
			return "", errors.New("Android root backend requires authorized su")
		}
	}
	return "adb", ctx.Err()
}

func (a *androidComputer) lock(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case a.gate <- struct{}{}:
		if err := ctx.Err(); err != nil {
			a.unlock()
			return err
		}
		return nil
	}
}

func (a *androidComputer) unlock() { <-a.gate }

func (a *androidComputer) geometry(ctx context.Context, backend string) (androidGeometry, error) {
	probe, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := a.shell(probe, backend, 2<<20, "/system/bin/dumpsys", "input")
	if err != nil {
		return androidGeometry{}, err
	}
	var geometry androidGeometry
	for _, match := range androidViewport.FindAllSubmatch(out, -1) {
		rotation, _ := strconv.Atoi(string(match[1]))
		w, _ := strconv.Atoi(string(match[2]))
		h, _ := strconv.Atoi(string(match[3]))
		candidate := androidGeometry{w, h, rotation * 90}
		if !validImageSize(w, h) || (geometry.width != 0 && candidate != geometry) {
			return androidGeometry{}, errors.New("ambiguous Android display geometry")
		}
		geometry = candidate
	}
	if geometry.width == 0 {
		return androidGeometry{}, errors.New("Android default display geometry unavailable")
	}
	return geometry, nil
}

func (a *androidComputer) screenshot(ctx context.Context, in ComputerScreenshotInput) (ComputerScreenshotOutput, error) {
	if err := a.lock(ctx); err != nil {
		return ComputerScreenshotOutput{}, err
	}
	defer a.unlock()
	backend, err := a.backend(ctx)
	if err != nil {
		return ComputerScreenshotOutput{}, err
	}
	before, beforeErr := a.geometry(ctx, backend)
	data, err := a.shell(ctx, backend, maxScreenshotBytes, "/system/bin/screencap", "-p")
	if err != nil {
		return ComputerScreenshotOutput{}, err
	}
	after, afterErr := a.geometry(ctx, backend)
	out, err := prepareImage(ctx, data, in)
	if err != nil {
		return out, err
	}
	out.Frame.ID = protocol.NewID()
	if beforeErr == nil && afterErr == nil && before == after && after.width == out.Frame.RawWidth && after.height == out.Frame.RawHeight {
		out.Frame.Rotation = &after.rotation
	}
	a.frame = androidFrame{meta: *out.Frame, width: out.Width, height: out.Height, backend: backend, expires: time.Now().Add(30 * time.Second)}
	a.pointer = nil
	return out, nil
}

type AndroidPoint struct {
	X       float64 `json:"x"`
	Y       float64 `json:"y"`
	Space   string  `json:"space,omitempty" jsonschema:"screen (default), image, or normalized (0 to 1 relative to the image)"`
	FrameID string  `json:"frame_id,omitempty" jsonschema:"required for image and normalized; optional for screen"`
}

type AndroidTouchInput struct {
	AndroidPoint
	End        *AndroidPoint `json:"end,omitempty" jsonschema:"swipe endpoint; defaults to the start coordinate for long press"`
	DurationMS int           `json:"duration_ms,omitempty" jsonschema:"zero taps, 1 to 5000 swipes or long presses"`
}

type AndroidLaunchInput struct {
	Package string `json:"package"`
}

func (f androidFrame) point(p AndroidPoint, geometry androidGeometry, backend string) (int, int, error) {
	if p.FrameID != "" || p.Space == "image" || p.Space == "normalized" {
		if p.FrameID == "" || p.FrameID != f.meta.ID || time.Now().After(f.expires) || backend != f.backend ||
			f.meta.Rotation == nil || *f.meta.Rotation != geometry.rotation || f.meta.RawWidth != geometry.width || f.meta.RawHeight != geometry.height {
			return 0, 0, errors.New("stale or unverified Android frame; capture a fresh screenshot")
		}
	}
	switch p.Space {
	case "", "screen":
		if !(p.X >= 0 && p.X < float64(geometry.width) && p.Y >= 0 && p.Y < float64(geometry.height)) {
			return 0, 0, errors.New("point is outside the Android screen")
		}
		return int(p.X), int(p.Y), nil
	case "normalized":
		if !(p.X >= 0 && p.X <= 1 && p.Y >= 0 && p.Y <= 1) {
			return 0, 0, errors.New("normalized coordinates must be between 0 and 1")
		}
		crop := f.meta.Crop
		return crop.X + min(crop.Width-1, int(p.X*float64(crop.Width))),
			crop.Y + min(crop.Height-1, int(p.Y*float64(crop.Height))), nil
	case "image":
		if !(p.X >= 0 && p.X < float64(f.width) && p.Y >= 0 && p.Y < float64(f.height)) {
			return 0, 0, errors.New("point is outside the Android image")
		}
		crop := f.meta.Crop
		return crop.X + min(crop.Width-1, int((float64(int(p.X))+0.5)*float64(crop.Width)/float64(f.width))),
			crop.Y + min(crop.Height-1, int((float64(int(p.Y))+0.5)*float64(crop.Height)/float64(f.height))), nil
	default:
		return 0, 0, errors.New("Android coordinate space must be screen, image, or normalized")
	}
}

func (e *Engine) androidControl(ctx context.Context, operation func(*androidComputer, string) error) error {
	if e.android == nil {
		return errors.New("this tool requires Android")
	}
	if !e.cfg.AllowComputerControl {
		return errors.New("Android computer control is disabled")
	}
	a := e.android
	if err := a.lock(ctx); err != nil {
		return err
	}
	defer a.unlock()
	backend, err := a.backend(ctx)
	if err != nil {
		return err
	}
	return operation(a, backend)
}

func (a *androidComputer) input(ctx context.Context, backend string, args ...string) error {
	_, err := a.shell(ctx, backend, 64<<10, append([]string{"/system/bin/input", "-d", "0"}, args...)...)
	return err
}

func (a *androidComputer) touch(ctx context.Context, backend string, in AndroidTouchInput) error {
	if in.DurationMS < 0 || in.DurationMS > 5000 || (in.End != nil && in.DurationMS == 0) {
		return errors.New("invalid Android gesture duration")
	}
	geometry, err := a.geometry(ctx, backend)
	if err != nil {
		return err
	}
	x, y, err := a.frame.point(in.AndroidPoint, geometry, backend)
	if err != nil {
		return err
	}
	if in.DurationMS == 0 {
		return a.input(ctx, backend, "tap", strconv.Itoa(x), strconv.Itoa(y))
	}
	endX, endY := x, y
	if in.End != nil {
		end := *in.End
		if end.Space == "" {
			end.Space = in.Space
		}
		if end.FrameID == "" {
			end.FrameID = in.FrameID
		}
		endX, endY, err = a.frame.point(end, geometry, backend)
		if err != nil {
			return err
		}
	}
	return a.input(ctx, backend, "swipe", strconv.Itoa(x), strconv.Itoa(y), strconv.Itoa(endX), strconv.Itoa(endY), strconv.Itoa(in.DurationMS))
}

func (e *Engine) androidTouch(ctx context.Context, in AndroidTouchInput) error {
	return e.androidControl(ctx, func(a *androidComputer, backend string) error {
		return a.touch(ctx, backend, in)
	})
}

func (e *Engine) androidLaunch(ctx context.Context, in AndroidLaunchInput) error {
	return e.androidControl(ctx, func(a *androidComputer, backend string) error {
		if len(in.Package) > 255 || !androidPackage.MatchString(in.Package) {
			return errors.New("invalid Android package name")
		}
		out, err := a.shell(ctx, backend, 64<<10, "/system/bin/am", "start", "-a", "android.intent.action.MAIN", "-c", "android.intent.category.LAUNCHER", "-p", in.Package)
		if err == nil && (strings.Contains(string(out), "Error:") || strings.Contains(string(out), "Exception")) {
			return errors.New("Android could not launch the package")
		}
		return err
	})
}

func (e *Engine) androidMove(ctx context.Context, in ComputerMoveInput) error {
	return e.androidControl(ctx, func(a *androidComputer, backend string) error {
		geometry, err := a.geometry(ctx, backend)
		if err != nil {
			return err
		}
		if _, _, err = a.frame.point(androidMovePoint(in), geometry, backend); err != nil {
			return err
		}
		a.pointer = &androidPointer{point: androidMovePoint(in), geometry: geometry, backend: backend, expires: time.Now().Add(30 * time.Second)}
		return nil
	})
}

type androidPointer struct {
	point    AndroidPoint
	geometry androidGeometry
	backend  string
	expires  time.Time
}

func androidMovePoint(in ComputerMoveInput) AndroidPoint {
	return AndroidPoint{X: float64(in.X), Y: float64(in.Y), Space: in.Space, FrameID: in.FrameID}
}

func (a *androidComputer) pointerPosition(geometry androidGeometry, backend string) (int, int, error) {
	p := a.pointer
	if p == nil || p.geometry != geometry || p.backend != backend || time.Now().After(p.expires) {
		return 0, 0, errors.New("Android virtual pointer is unset or stale; move it again")
	}
	return a.frame.point(p.point, geometry, backend)
}

func (e *Engine) androidClick(ctx context.Context, in ComputerClickInput) error {
	return e.androidControl(ctx, func(a *androidComputer, backend string) error {
		button, err := mouseButton(in.Button)
		if err != nil || button != "1" || in.Clicks < 0 || in.Clicks > 5 {
			return errors.New("Android supports 1 to 5 left clicks")
		}
		for range max(1, in.Clicks) {
			geometry, err := a.geometry(ctx, backend)
			if err != nil {
				return err
			}
			x, y, err := a.pointerPosition(geometry, backend)
			if err != nil {
				return err
			}
			if err := a.input(ctx, backend, "tap", strconv.Itoa(x), strconv.Itoa(y)); err != nil {
				return err
			}
		}
		return nil
	})
}

func (e *Engine) androidScroll(ctx context.Context, in ComputerScrollInput) error {
	return e.androidControl(ctx, func(a *androidComputer, backend string) error {
		if in.DX < -50 || in.DX > 50 || in.DY < -50 || in.DY > 50 {
			return errors.New("Android scroll magnitude must be <= 50")
		}
		if in.DX == 0 && in.DY == 0 {
			return nil
		}
		geometry, err := a.geometry(ctx, backend)
		if err != nil {
			return err
		}
		x, y, err := a.pointerPosition(geometry, backend)
		if err != nil {
			return err
		}
		endX := max(0, min(geometry.width-1, x-in.DX*24))
		endY := max(0, min(geometry.height-1, y-in.DY*24))
		if x == endX && y == endY {
			return errors.New("Android scroll would leave the screen")
		}
		return a.input(ctx, backend, "swipe", strconv.Itoa(x), strconv.Itoa(y), strconv.Itoa(endX), strconv.Itoa(endY), "300")
	})
}

func (e *Engine) androidType(ctx context.Context, in ComputerTypeInput) error {
	return e.androidControl(ctx, func(a *androidComputer, backend string) error {
		if len(in.Text) > 1024 || in.DelayMS != 0 {
			return errors.New("Android input accepts up to 1024 characters with no delay_ms")
		}
		for _, r := range in.Text {
			if r < 0x20 || r > 0x7e {
				return errors.New("Android input text supports printable ASCII only")
			}
		}
		if strings.Contains(in.Text, "%s") {
			return errors.New("Android input reserves the literal sequence %s")
		}
		if in.Text == "" {
			return nil
		}
		return a.input(ctx, backend, "text", strings.ReplaceAll(in.Text, " ", "%s"))
	})
}

func (e *Engine) androidKey(ctx context.Context, in ComputerKeyInput) error {
	return e.androidControl(ctx, func(a *androidComputer, backend string) error {
		key := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(in.Keys)), "KEYCODE_")
		switch key {
		case "RETURN":
			key = "ENTER"
		case "BACKSPACE":
			key = "DEL"
		case "LEFT", "RIGHT", "UP", "DOWN":
			key = "DPAD_" + key
		}
		switch key {
		case "HOME", "BACK", "ENTER", "DEL", "FORWARD_DEL", "DPAD_UP", "DPAD_DOWN", "DPAD_LEFT", "DPAD_RIGHT", "DPAD_CENTER", "TAB", "SPACE", "ESCAPE", "APP_SWITCH", "VOLUME_UP", "VOLUME_DOWN":
			return a.input(ctx, backend, "keyevent", "KEYCODE_"+key)
		default:
			return errors.New("unsupported Android key; use a single named key such as HOME or BACK")
		}
	})
}
