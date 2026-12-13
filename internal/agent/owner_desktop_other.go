//go:build !linux || android

package agent

import (
	"context"
	"errors"
)

func (c *Client) runPrivateDesktop(context.Context, string) error {
	return errors.New("private desktop requires Linux Wayland")
}
