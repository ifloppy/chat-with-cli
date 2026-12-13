//go:build !linux || android

package engine

import "context"

func (e *Engine) OpenPrivatePTY(context.Context, PrivatePTYSource) (PrivatePTY, error) {
	return nil, errPrivatePTY
}
