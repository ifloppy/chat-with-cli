package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func androidTestPNG(t *testing.T) []byte {
	t.Helper()
	im := image.NewRGBA(image.Rect(0, 0, 8, 6))
	im.Set(3, 3, color.RGBA{R: 255, A: 255})
	var b bytes.Buffer
	if err := png.Encode(&b, im); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestAndroidScreenshotGeometryAndInput(t *testing.T) {
	a, err := newAndroidComputer("auto", "")
	if err != nil {
		t.Fatal(err)
	}
	pngBytes := androidTestPNG(t)
	viewport := "Viewport INTERNAL: displayId=0, uniqueId=local:1, orientation=0, logicalFrame=[0, 0, 8, 6]"
	var commands []string
	a.run = func(_ context.Context, _ int, name string, args ...string) ([]byte, error) {
		if name != "su" || len(args) != 2 || args[0] != "-c" {
			t.Fatalf("unexpected root argv: %s %v", name, args)
		}
		command := args[1]
		switch {
		case strings.Contains(command, "/system/bin/id"):
			return []byte("0\n"), nil
		case strings.Contains(command, "/system/bin/dumpsys"):
			return []byte(viewport), nil
		case command == "'/system/bin/screencap' '-p'":
			return pngBytes, nil
		default:
			commands = append(commands, command)
			return nil, nil
		}
	}
	e := &Engine{android: a, cfg: Config{AllowScreen: true}}
	ctx := context.Background()
	shot, err := e.Screenshot(ctx, ComputerScreenshotInput{
		Format: "jpeg", Crop: &ComputerUIBounds{X: 2, Y: 2, Width: 4, Height: 4}, ResizeWidth: 2, ResizeHeight: 3,
	})
	if err != nil || shot.Frame == nil || shot.Frame.Rotation == nil || *shot.Frame.Rotation != 0 ||
		shot.Width != 2 || shot.Height != 2 || shot.Frame.RawWidth != 8 || shot.MIMEType != "image/jpeg" {
		t.Fatalf("unexpected screenshot metadata: %+v (%v)", shot.Frame, err)
	}
	touch := AndroidTouchInput{AndroidPoint: AndroidPoint{X: 0, Y: 0, Space: "image", FrameID: shot.Frame.ID}}
	if err := e.androidTouch(ctx, touch); err == nil || len(commands) != 0 {
		t.Fatalf("screen permission granted input: %v", err)
	}
	e.cfg.AllowComputerControl = true
	if err := e.androidTouch(ctx, touch); err != nil || len(commands) != 1 ||
		commands[0] != "'/system/bin/input' '-d' '0' 'tap' '3' '3'" {
		t.Fatalf("unexpected mapped touch: %v (%v)", commands, err)
	}
	viewport = strings.Replace(viewport, "orientation=0", "orientation=2", 1)
	if err := e.androidTouch(ctx, touch); err == nil || len(commands) != 1 {
		t.Fatalf("rotation failed to invalidate geometry: %v", err)
	}
	viewport = "unrecognized OEM dump"
	observed, err := e.ComputerObserve(ctx, ComputerObserveInput{})
	if err != nil || observed.Screenshot == nil || observed.Screenshot.Frame.Rotation != nil {
		t.Fatalf("visual observation should work without geometry or accessibility: %v", err)
	}
	if _, err := e.ComputerObserve(ctx, ComputerObserveInput{IncludeUI: true}); err == nil {
		t.Fatal("UI dump passed without accessibility permission")
	}
	e.cfg.AllowAccessibility = true
	observed, err = e.ComputerObserve(ctx, ComputerObserveInput{IncludeUI: true})
	if err != nil || observed.Screenshot == nil || observed.UIError == "" {
		t.Fatalf("UI dump failure should preserve the image: %v", err)
	}
	e.cfg.AllowScreen = false
	if _, err := e.Screenshot(ctx, ComputerScreenshotInput{}); err == nil {
		t.Fatal("input permission granted screenshot")
	}
}

func TestAndroidBackendAndActions(t *testing.T) {
	if _, err := newAndroidComputer("adb", ""); err == nil {
		t.Fatal("accepted missing serial")
	}
	if _, err := newAndroidComputer("auto", "-t"); err == nil {
		t.Fatal("accepted option as serial")
	}
	a, err := newAndroidComputer("auto", "localhost:5555")
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	a.run = func(_ context.Context, _ int, name string, args ...string) ([]byte, error) {
		if name == "su" {
			return nil, errors.New("denied")
		}
		if name != "adb" || len(args) != 9 || strings.Join(args[:8], " ") != "-H 127.0.0.1 -P 5037 -s localhost:5555 shell -T" {
			t.Fatalf("wrong adb invocation: %s %v", name, args)
		}
		count++
		if !strings.Contains(args[8], "'keyevent' 'KEYCODE_HOME'") {
			t.Fatalf("wrong input command: %s", args[8])
		}
		return nil, nil
	}
	e := &Engine{android: a, cfg: Config{AllowComputerControl: true}}
	home := AndroidAction{Key: &ComputerKeyInput{Keys: "HOME"}}
	out, err := e.androidActions(context.Background(), AndroidActionsInput{Actions: []AndroidAction{
		home, {Type: &ComputerTypeInput{Text: "中文"}}, home,
	}})
	if err != nil || out.Completed != 1 || !strings.Contains(out.Error, "ASCII") || count != 1 {
		t.Fatalf("batch did not stop at invalid step: %+v %v, commands=%d", out, err, count)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	out, err = e.androidActions(ctx, AndroidActionsInput{Actions: []AndroidAction{home}})
	if err != nil || out.Completed != 0 || out.Error != "context canceled" || count != 1 {
		t.Fatalf("batch ignored cancellation: %+v %v", out, err)
	}
	if got := androidShellArg("a'b;$(echo nope)"); got != "'a'\"'\"'b;$(echo nope)'" {
		t.Fatalf("bad shell quoting: %s", got)
	}
}

func TestAndroidUIParseAndPasswordSuppression(t *testing.T) {
	data := []byte(`<?xml version="1.0"?><hierarchy rotation="0">
<node class="container" password="false"><node text="Play" package="com.example.game" class="android.widget.Button" password="false" enabled="true" clickable="true" bounds="[1,2][5,6]" />
<node text="private" password="true"><node text="private child" password="false" /></node></node></hierarchy>
UI hierchary dumped to: /proc/self/fd/1`)
	out, err := parseAndroidUI(context.Background(), data, ComputerUIFindInput{Query: "play", RequiredStates: []string{"visible", "enabled"}})
	if err != nil || len(out.Nodes) != 1 || len(out.Nodes[0].Actions) != 1 || out.Nodes[0].Bounds.Width != 4 {
		t.Fatalf("unexpected parsed UI: %+v %v", out, err)
	}
	out, err = parseAndroidUI(context.Background(), data, ComputerUIFindInput{Query: "private"})
	if err != nil || len(out.Nodes) != 0 {
		t.Fatalf("password subtree was exposed: %+v %v", out, err)
	}
}

func TestReadImageUsesFileBoundary(t *testing.T) {
	dir := t.TempDir()
	data := androidTestPNG(t)
	if err := os.WriteFile(filepath.Join(dir, "image.png"), data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("image.png", filepath.Join(dir, "link.png")); err != nil {
		t.Fatal(err)
	}
	e, err := New(Config{Roots: []string{dir}, StateDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	for _, path := range []string{"image.png", "link.png", filepath.Join(e.cfg.StateDir, "private.png")} {
		in, _ := json.Marshal(FileReadImageInput{Path: path})
		result, err := e.Invoke(context.Background(), "fs_read_image", in)
		if path == "image.png" {
			if err != nil || !bytes.Equal(result.(ComputerScreenshotOutput).Data, data) {
				t.Fatalf("valid image rejected: %v", err)
			}
		} else if err == nil {
			t.Fatalf("accepted disallowed file %s", path)
		}
	}
	if _, err := prepareImage(context.Background(), data[:30], ComputerScreenshotInput{}); err == nil {
		t.Fatal("accepted truncated PNG")
	}
	if _, err := prepareImage(context.Background(), data, ComputerScreenshotInput{ResizeWidth: 16000, ResizeHeight: 16000, Stretch: true}); err == nil {
		t.Fatal("accepted oversized resize")
	}
}

func TestAndroidCommandOutputAndCancellation(t *testing.T) {
	if _, err := runAndroidCommand(context.Background(), 4, "sh", "-c", "printf 12345"); err == nil {
		t.Fatal("command exceeded output limit")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := runAndroidCommand(ctx, 128, "sh", "-c", "exec sleep 5"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("command ignored cancellation: %v", err)
	}
}
