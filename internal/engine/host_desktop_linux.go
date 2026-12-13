//go:build linux && !android

package engine

// Call only while holding the connection's ordinary-RPC exclusion gate.
// Desktop never closes an old MCP Portal session or stops a running job to
// make room for itself. Unrelated programs are not controlled by this gate.
func (e *Engine) HostDesktopIdle() bool {
	if e == nil || e.tasks == nil || len(e.tasks.slots) != 0 || e.killSwitchActive() || !e.computerMu.TryLock() {
		return false
	}
	defer e.computerMu.Unlock()
	if !e.portalMu.TryLock() {
		return false
	}
	defer e.portalMu.Unlock()
	if e.portal != nil && !e.portal.isClosed() {
		return false
	}
	e.privatePTYMu.Lock()
	busy := e.privatePTY != nil || e.privatePTYClosed
	e.privatePTYMu.Unlock()
	e.privateDesktopMu.Lock()
	defer e.privateDesktopMu.Unlock()
	return !busy && e.privateDesktopDone == nil && !e.privateDesktopClosed
}

// Keep normal tools excluded during teardown, including a rejected prompt
// whose local process can still be exiting after RequestPrivateDesktop fails.
func (e *Engine) WaitForDesktopCleanup() {
	e.privateDesktopMu.Lock()
	done := e.privateDesktopDone
	e.privateDesktopMu.Unlock()
	if done != nil {
		<-done
	}
}
