// Test-only observation of teardown; unavailable to production binaries.
package engine

func (e *Engine) PrivatePTYFixtureDone() <-chan struct{} {
	e.privatePTYMu.Lock()
	defer e.privatePTYMu.Unlock()
	if e.privatePTY != nil {
		return e.privatePTY.done
	}
	return nil
}
