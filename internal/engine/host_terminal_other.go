//go:build !linux || android

package engine

func (e *Engine) NewHostTerminal() (HostTerminal, error) { return nil, errPrivatePTY }
func (e *Engine) NewHostTerminalWithApproval(func() string) (HostTerminal, error) {
	return nil, errPrivatePTY
}
