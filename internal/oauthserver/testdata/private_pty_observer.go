// Test-only observation of teardown; unavailable to production binaries.
package engine

func (e *Engine) HostPTYFixtureScope() string {
	e.privatePTYMu.Lock()
	defer e.privatePTYMu.Unlock()
	if e.privatePTY != nil {
		return e.privatePTY.hostScope
	}
	return ""
}

func (e *Engine) PrivatePTYFixtureDone() <-chan struct{} {
	e.privatePTYMu.Lock()
	defer e.privatePTYMu.Unlock()
	if e.privatePTY != nil {
		return e.privatePTY.done
	}
	return nil
}
