package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"image"
	"image/png"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/ifloppy/chat-with-cli/internal/engine"
	"github.com/ifloppy/chat-with-cli/internal/mcpserver"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type imageAccountCaller struct{ broker *Broker }

func (c imageAccountCaller) Call(context.Context, string, json.RawMessage) (json.RawMessage, error) {
	return nil, errors.New("expected account device routing")
}

func (c imageAccountCaller) Devices(context.Context) ([]mcpserver.AccountDevice, error) {
	return []mcpserver.AccountDevice{{Selector: "phone", Online: true, Enabled: true}}, nil
}

func (c imageAccountCaller) CallDevice(ctx context.Context, device, method string, raw json.RawMessage) (json.RawMessage, error) {
	return c.broker.Call(ctx, device, method, raw)
}

func TestAndroidImagesThroughRelayAndMCP(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		t.Skipf("loopback listener unavailable: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}

	broker := NewBroker()
	mux := http.NewServeMux()
	mux.Handle("/agent/{device}", broker.AgentHandler())
	httpServer := httptest.NewUnstartedServer(mux)
	httpServer.Listener = listener
	httpServer.Start()
	defer httpServer.Close()

	conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(httpServer.URL, "http")+"/agent/phone",
		&websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer test-only"}}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()

	var data bytes.Buffer
	if err := png.Encode(&data, image.NewRGBA(image.Rect(0, 0, 2, 2))); err != nil {
		t.Fatal(err)
	}
	rotation := 0
	shot := engine.ComputerScreenshotOutput{
		Width: 2, Height: 2, MIMEType: "image/png", Data: data.Bytes(),
		Frame: &engine.ComputerFrame{ID: "test-frame", RawWidth: 2, RawHeight: 2, Rotation: &rotation},
	}
	agentDone := make(chan error, 1)
	hello, err := json.Marshal(protocol.AgentCapabilities{Features: []string{"fs_read_image_v1", "android_computer_use_v1"}})
	if err != nil {
		t.Fatal(err)
	}
	message, err := json.Marshal(protocol.Request{ID: protocol.NewID(), Method: "agent_hello", Args: hello})
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Write(ctx, websocket.MessageText, message); err != nil {
		t.Fatal(err)
	}
	go func() {
		agentDone <- serveImageFixture(ctx, conn, shot)
	}()
	for !broker.DeviceSupportsFeature("phone", "fs_read_image_v1") {
		select {
		case <-ctx.Done():
			t.Fatal("fixture agent did not connect")
		case <-time.After(time.Millisecond):
		}
	}

	srv := mcpserver.New(imageAccountCaller{broker})
	client := mcp.NewClient(&mcp.Implementation{Name: "image-relay-test", Version: "1"}, nil)
	srvTransport, clientTransport := mcp.NewInMemoryTransports()
	ss, err := srv.Connect(ctx, srvTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ss.Close()
	cs, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	for _, method := range []string{"computer_screenshot", "fs_read_image", "computer_observe"} {
		args := map[string]any{"device": "phone"}
		if method == "fs_read_image" {
			args["path"] = "test.png"
		}
		result, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: method, Arguments: args})
		if err != nil || result.IsError || len(result.Content) != 1 {
			t.Fatalf("%s did not return exactly one image: %v (%v)", method, result, err)
		}
		img, ok := result.Content[0].(*mcp.ImageContent)
		if !ok || img.MIMEType != shot.MIMEType || !bytes.Equal(img.Data, shot.Data) {
			t.Fatalf("%s lost typed image data", method)
		}
		meta, err := json.Marshal(result.StructuredContent)
		if err != nil || bytes.Contains(meta, []byte(`"data"`)) ||
			(bytes.Contains(meta, []byte("test-frame")) != (method != "fs_read_image")) {
			t.Fatalf("%s returned incorrect metadata: %s (%v)", method, meta, err)
		}
	}
	if err := <-agentDone; err != nil {
		t.Fatal(err)
	}
}

func serveImageFixture(ctx context.Context, conn *websocket.Conn, shot engine.ComputerScreenshotOutput) error {
	for range 3 {
		_, data, err := conn.Read(ctx)
		if err != nil {
			return err
		}
		var request protocol.Request
		if err := json.Unmarshal(data, &request); err != nil {
			return err
		}
		var result any = shot
		switch request.Method {
		case "computer_screenshot":
		case "computer_observe":
			result = engine.ComputerObserveOutput{Screenshot: &shot}
		case "fs_read_image":
			file := shot
			file.Frame = nil
			result = file
		default:
			return errors.New("unexpected fixture method")
		}
		raw, err := json.Marshal(result)
		if err != nil {
			return err
		}
		response, err := json.Marshal(protocol.Response{ID: request.ID, Result: raw})
		if err != nil {
			return err
		}
		if err := conn.Write(ctx, websocket.MessageText, response); err != nil {
			return err
		}
	}
	return nil
}
