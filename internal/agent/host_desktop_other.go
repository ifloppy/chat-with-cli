//go:build !linux || android

package agent

import "context"

func (c *Client) hostDesktopLink(ctx context.Context, token string, owner *ownerSocket) context.Context {
	return ctx
}
