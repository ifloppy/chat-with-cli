//go:build !linux || android

package engine

func (e *Engine) NewHostTerminal() (HostTerminal, error) { return nil, errPrivatePTY }
