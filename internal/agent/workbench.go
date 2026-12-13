package agent

import (
	"context"
	"encoding/json"

	"github.com/ifloppy/chat-with-cli/internal/protocol"
)

// No Engine.Invoke fallback and no terminal payloads in MCP audit observers.
// A handler is a local capability, never derived from an execution profile.
func (c *Client) handleWorkbench(ctx context.Context, method protocol.WorkbenchMethod, req protocol.Request) protocol.Response {
	denied := protocol.Response{ID: req.ID, Error: "workbench operation unavailable"}
	handler := c.Workbench[method]
	var msg protocol.WorkbenchMessage
	if handler == nil || !method.Valid() || c.Identity == nil || c.Identity.ID() != c.DeviceID ||
		len(req.Args) > protocol.MaxWorkbenchFrame+4096 || json.Unmarshal(req.Args, &msg) != nil ||
		msg.Scope.Route != "id/"+c.DeviceID || len(msg.Body) == 0 || msg.Body[0] != '{' || len(msg.Body) > protocol.MaxWorkbenchFrame {
		return denied
	}
	ctx = protocol.WithWorkbenchScope(ctx, msg.Scope)
	if _, ok := protocol.WorkbenchScopeFrom(ctx); !ok {
		return denied
	}
	if c.AuthorizeRequest != nil && c.AuthorizeRequest(ctx, protocol.Request{ID: req.ID, Method: req.Method}) != nil {
		return denied
	}
	result, err := handler(ctx, msg.Body)
	if _, ok := protocol.WorkbenchScopeFrom(ctx); !ok || err != nil || len(result) > protocol.MaxWorkbenchFrame || !json.Valid(result) {
		return denied
	}
	return protocol.Response{ID: req.ID, Result: result}
}
