//go:build !linux

package engine

import (
	"context"
	"errors"

	"github.com/ifloppy/chat-with-cli/internal/protocol"
)

func (e *Engine) BrowserUploadsAvailable() bool                            { return false }
func (e *Engine) BrowserUploadContext(ctx context.Context) context.Context { return ctx }
func (e *Engine) browserUpload(_ context.Context, _ protocol.BrowserUploadRequest) (protocol.BrowserUploadReply, error) {
	return protocol.BrowserUploadReply{}, errors.New("browser upload unavailable")
}
