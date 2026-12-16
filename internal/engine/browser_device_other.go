//go:build !linux

package engine

import (
	"context"
	"errors"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
)

func (e *Engine) BrowserResourcesAvailable() bool { return false }
func (e *Engine) BrowserFilesAvailable() bool     { return false }
func (e *Engine) browserResources(_ context.Context) (protocol.BrowserResourceSnapshot, error) {
	return protocol.BrowserResourceSnapshot{}, errors.New("resource counters unavailable")
}
func (e *Engine) browserFiles(_ context.Context, _ protocol.BrowserFilesQuery) (protocol.BrowserFilesSnapshot, error) {
	return protocol.BrowserFilesSnapshot{}, errors.New("browser directory browsing unavailable")
}
