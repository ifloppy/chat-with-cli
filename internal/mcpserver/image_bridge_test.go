package mcpserver

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/ifloppy/chat-with-cli/internal/engine"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type bridgeFixtureCaller struct {
	shot              engine.ComputerScreenshotOutput
	withoutScreenshot bool
	calls             int
	device            string
	method            string
	args              json.RawMessage
}

func (f *bridgeFixtureCaller) Call(context.Context, string, json.RawMessage) (json.RawMessage, error) {
	return nil, errors.New("expected account routing")
}

func (f *bridgeFixtureCaller) Devices(context.Context) ([]AccountDevice, error) {
	return []AccountDevice{{Selector: "phone", Online: true, Enabled: true}}, nil
}

func (f *bridgeFixtureCaller) CallDevice(_ context.Context, device, method string, raw json.RawMessage) (json.RawMessage, error) {
	f.calls++
	f.device, f.method, f.args = device, method, append(json.RawMessage(nil), raw...)
	switch method {
	case "computer_screenshot", "fs_read_image":
		shot := f.shot
		if method == "fs_read_image" {
			shot.Frame = nil
		}
		return json.Marshal(shot)
	case "computer_observe":
		out := engine.ComputerObserveOutput{ScreenshotReason: "test"}
		if !f.withoutScreenshot {
			out.Screenshot = &f.shot
		}
		return json.Marshal(out)
	default:
		return nil, errors.New("unexpected method")
	}
}

func TestOptionalImageBridgePreservesFrameAndNativeDefault(t *testing.T) {
	ctx := context.Background()
	data := tinyPNG(t)
	caller := &bridgeFixtureCaller{shot: engine.ComputerScreenshotOutput{
		Data: data, MIMEType: "image/png", Width: 1, Height: 1,
		Frame: &engine.ComputerFrame{ID: "test-frame", RawWidth: 1, RawHeight: 1},
	}}
	srv := New(caller)
	st, ct := mcp.NewInMemoryTransports()
	ss, err := srv.Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ss.Close()
	client := mcp.NewClient(&mcp.Implementation{Name: "bridge-test", Version: "1"}, nil)
	cs, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	call := func(method string, args map[string]any) *mcp.CallToolResult {
		t.Helper()
		args["device"] = "phone"
		result, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: method, Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	for _, method := range []string{"computer_screenshot", "fs_read_image", "computer_observe"} {
		for _, mode := range []string{"", "native", "bridge"} {
			args := map[string]any{}
			if mode != "" {
				args["image_delivery"] = mode
			}
			if method == "fs_read_image" {
				args["path"] = "fixture.png"
			}
			if method == "computer_observe" {
				args["screenshot"] = "always"
			}
			r := call(method, args)
			if r.IsError || len(r.Content) != 1 {
				t.Fatalf("%s/%s unexpected result: %+v", method, mode, r)
			}
			if caller.device != "phone" || caller.method != method || bytes.Contains(caller.args, []byte("image_delivery")) {
				t.Fatalf("bridge option escaped MCP boundary: %s %s %s", caller.device, caller.method, caller.args)
			}
			blob, err := json.Marshal(r.StructuredContent)
			if err != nil {
				t.Fatal(err)
			}
			var meta engine.ComputerScreenshotMetaOutput
			if method == "computer_observe" {
				var out engine.ComputerObserveMetaOutput
				if err := json.Unmarshal(blob, &out); err != nil || out.Screenshot == nil {
					t.Fatalf("bad observation: %v", err)
				}
				meta = *out.Screenshot
			} else if err := json.Unmarshal(blob, &meta); err != nil {
				t.Fatal(err)
			}
			if meta.Width != 1 || meta.Height != 1 || meta.MIMEType != "image/png" {
				t.Fatalf("metadata changed: %+v", meta)
			}
			if method != "fs_read_image" && (meta.Frame == nil || meta.Frame.ID != "test-frame") {
				t.Fatal("frame metadata lost")
			}
			if mode == "bridge" {
				txt, ok := r.Content[0].(*mcp.TextContent)
				if !ok || strings.Contains(txt.Text, base64.StdEncoding.EncodeToString(data)) {
					t.Fatal("base64 must not be duplicated into fallback text")
				}
				if meta.Image == nil || meta.Image.Type != "image" || meta.Image.MIMEType != "image/png" {
					t.Fatal("missing bridge envelope")
				}
				decoded, err := base64.StdEncoding.DecodeString(meta.Image.Data)
				if err != nil || !bytes.Equal(decoded, data) {
					t.Fatal("bridge changed image bytes")
				}
			} else {
				img, ok := r.Content[0].(*mcp.ImageContent)
				if !ok || !bytes.Equal(img.Data, data) || meta.Image != nil {
					t.Fatal("native transport changed")
				}
			}
		}
	}
	before := caller.calls
	r := call("computer_screenshot", map[string]any{"image_delivery": "invalid"})
	if !r.IsError || caller.calls != before {
		t.Fatal("invalid transport dispatched")
	}
	caller.withoutScreenshot = true
	r = call("computer_observe", map[string]any{"screenshot": "never", "image_delivery": "bridge"})
	if r.IsError {
		t.Fatal("UI only observe failed")
	}
	out, err := json.Marshal(r.StructuredContent)
	if err != nil || bytes.Contains(out, []byte(`"image"`)) {
		t.Fatal("unexpected UI-only bridge image")
	}
}

func TestBridgeImageSizeAndTypeBoundaries(t *testing.T) {
	for _, shot := range []engine.ComputerScreenshotOutput{
		{MIMEType: "image/png", Data: make([]byte, maxBridgeImageBytes+1)},
		{MIMEType: "image/png"},
		{MIMEType: "image/gif", Data: []byte{1}},
	} {
		if _, _, err := imageDeliveryResult(shot, "bridge"); err == nil {
			t.Fatal("invalid bridge image accepted")
		}
	}
	shot := engine.ComputerScreenshotOutput{MIMEType: "image/png", Data: make([]byte, maxBridgeImageBytes+1)}
	if _, content, err := imageDeliveryResult(shot, "native"); err != nil || len(content) != 1 {
		t.Fatal("bridge limit affected native transport")
	}
}
