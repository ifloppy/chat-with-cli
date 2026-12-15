package agent

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
	"testing"
)

func TestClipboardObserversReceiveNoText(t *testing.T) {
	observed, approved := false, false
	c := &Client{OnToolCall: func(call ToolCall) {
		observed = true
		if call.Method != protocol.MethodAndroidClipboard || len(call.Args) != 0 {
			t.Fatal("observer saw clipboard payload")
		}
	}, AuthorizeRequest: func(_ context.Context, req protocol.Request) error {
		approved = true
		if len(req.Args) != 0 {
			t.Fatal("approval saw clipboard payload")
		}
		return errors.New("denied")
	}}
	result := c.handle(context.Background(), protocol.Request{ID: "test", Method: protocol.MethodAndroidClipboard, Args: json.RawMessage(`{"text":"sensitive-placeholder"}`)})
	if !observed || !approved || result.Error != "denied" {
		t.Fatal("local denial ignored")
	}
}
