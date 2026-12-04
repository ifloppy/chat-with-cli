//go:build !windows

package engine

import "context"

func (e *Engine) nativeComputerInfo() *ComputerInfoOutput { return nil }
func (e *Engine) nativeScreenshot(context.Context, ComputerScreenshotInput) (ComputerScreenshotOutput, bool, error) {
	return ComputerScreenshotOutput{}, false, nil
}
func (e *Engine) nativeComputerMove(context.Context, ComputerMoveInput) (bool, error) {
	return false, nil
}
func (e *Engine) nativeComputerClick(context.Context, ComputerClickInput) (bool, error) {
	return false, nil
}
func (e *Engine) nativeComputerScroll(context.Context, ComputerScrollInput) (bool, error) {
	return false, nil
}
func (e *Engine) nativeComputerType(context.Context, ComputerTypeInput) (bool, error) {
	return false, nil
}
func (e *Engine) nativeComputerKey(context.Context, ComputerKeyInput) (bool, error) {
	return false, nil
}
