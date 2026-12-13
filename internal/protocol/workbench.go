package protocol

import (
	"context"
	"encoding/json"
	"time"
)

// Workbench messages are not MCP tool names. Each independently opted-in
// handler receives a connection lifetime, not a detached task lifetime.
type WorkbenchMethod string

const (
	WorkbenchTerminal WorkbenchMethod = "workbench_terminal_v1"
	WorkbenchDesktop  WorkbenchMethod = "workbench_desktop_v1"
	MaxWorkbenchFrame                 = 2 << 20
)

func (m WorkbenchMethod) Valid() bool {
	return m == WorkbenchTerminal || m == WorkbenchDesktop
}

type WorkbenchHandler func(context.Context, json.RawMessage) (json.RawMessage, error)
type WorkbenchHandlers map[WorkbenchMethod]WorkbenchHandler

// No bearer, browser cookie, or user-supplied identity crosses this boundary.
// BrowserID is a grant-specific opaque digest, not a login token.
type WorkbenchScope struct {
	BrowserID, UserID, GrantID, Route string
	ExpiresAt                         time.Time
}

type WorkbenchMessage struct {
	Scope WorkbenchScope
	Body  json.RawMessage
}

type workbenchScopeKey struct{}

func WithWorkbenchScope(ctx context.Context, scope WorkbenchScope) context.Context {
	return context.WithValue(ctx, workbenchScopeKey{}, scope)
}

func WorkbenchScopeFrom(ctx context.Context) (WorkbenchScope, bool) {
	s, ok := ctx.Value(workbenchScopeKey{}).(WorkbenchScope)
	return s, ok && ctx.Err() == nil && s.BrowserID != "" && s.UserID != "" && s.GrantID != "" &&
		s.Route != "" && time.Now().Before(s.ExpiresAt)
}
