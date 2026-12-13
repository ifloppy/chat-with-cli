package engine

import "context"

// WorkbenchContext ties opt-in workbench providers to the same emergency
// stop as local operations. Never start a provider under an active stop.
func (e *Engine) WorkbenchContext(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel, stopped := e.callContext(parent)
	if stopped || e.checkContext(ctx) != nil {
		cancel()
		ctx, cancel = context.WithCancel(parent)
		cancel()
	}
	return ctx, cancel
}
