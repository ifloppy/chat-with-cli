// Package workbenchterm owns a temporary, isolated browser terminal. It
// never attaches to a host shell or the persistent MCP task registry.
package workbenchterm

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"sync"
	"time"
)

const (
	maxLifetime = 30 * time.Minute
	idleTimeout = 5 * time.Minute
	recheck     = 250 * time.Millisecond
	frameBytes  = 32 << 10
	outputBytes = 8 << 20
	inputBytes  = 8 << 20
)

var (
	ErrDenied = errors.New("terminal session unavailable")
	ErrLimit  = errors.New("terminal limit reached")
)

// Scope comes from authenticated server state, never from browser form data.
// BrowserID is an opaque handle, not a cookie. GrantID must be specific to the
// workbench, not an existing shell share. Owner sessions also require a grant.
type Scope struct {
	BrowserID, UserID, GrantID, Route string
}

type Grant struct {
	Scope
	ExpiresAt time.Time
	// A fast, concurrency-safe check of the original terminal authorization:
	// browser, grant, underlying share, local opt-in and device state.
	StillAllowed func(Scope) bool
}

// IsolatedRunner must allocate a fresh isolated PTY for the approved workspace.
// Close must unblock concurrent reads/writes and tear down all session-owned
// resources. There is intentionally no host-shell fallback or command argument.
type IsolatedRunner interface {
	StartIsolated(context.Context, Scope) (io.ReadWriteCloser, error)
}

// Only providers supporting actual terminal resizing should implement this.
type resizer interface {
	Resize(cols, rows uint16) error
}

// Key binds each operation to both its verified caller and this terminal.
type Key struct {
	Scope
	ID string
}

type Session struct {
	id       string
	grant    Grant
	pty      io.ReadWriteCloser
	ctx      context.Context
	cancel   context.CancelFunc
	done     chan struct{}
	activity sync.Mutex
	last     time.Time
	input    sync.Mutex
	output   sync.Mutex
	outLeft  int
	inLeft   int
}

// Open ties the PTY to the caller's lifetime. The owner cancels parent on
// disconnect/revocation. Wait for Done before releasing a session quota slot.
func Open(parent context.Context, g Grant, runner IsolatedRunner) (*Session, error) {
	now := time.Now()
	if runner == nil || parent == nil || parent.Err() != nil || g.BrowserID == "" || g.UserID == "" ||
		g.GrantID == "" || g.Route == "" || !g.ExpiresAt.After(now) ||
		g.StillAllowed == nil || !g.StillAllowed(g.Scope) {
		return nil, ErrDenied
	}
	deadline := now.Add(maxLifetime)
	if g.ExpiresAt.Before(deadline) {
		deadline = g.ExpiresAt
	}
	ctx, cancel := context.WithDeadline(parent, deadline)
	pty, err := runner.StartIsolated(ctx, g.Scope)
	if err != nil || pty == nil || ctx.Err() != nil || !g.StillAllowed(g.Scope) {
		cancel()
		if pty != nil {
			_ = pty.Close()
		}
		if err != nil {
			return nil, err
		}
		return nil, ErrDenied
	}
	s := &Session{
		id: "term-" + rand.Text(), grant: g, pty: pty, ctx: ctx, cancel: cancel,
		done: make(chan struct{}), last: time.Now(), outLeft: outputBytes, inLeft: inputBytes,
	}
	go s.watch()
	return s, nil
}

func (s *Session) ID() string            { return s.id }
func (s *Session) Done() <-chan struct{} { return s.done }

func (s *Session) watch() {
	tick := time.NewTicker(recheck)
	defer tick.Stop()
	defer close(s.done)
	defer s.pty.Close()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-tick.C:
			if !s.allowed() {
				return
			}
		}
	}
}

func (s *Session) allowed() bool {
	s.activity.Lock()
	idle := time.Since(s.last)
	s.activity.Unlock()
	if idle >= idleTimeout || s.ctx.Err() != nil || !s.grant.StillAllowed(s.grant.Scope) || s.ctx.Err() != nil {
		s.cancel()
		return false
	}
	return true
}

// Compare immutable identity before queueing behind any blocking PTY I/O.
// Recheck live authorization only once the operation can actually proceed.
func (s *Session) owns(k Key) bool {
	return k.ID == s.id && k.Scope == s.grant.Scope
}

func (s *Session) Stop(k Key) error {
	if !s.owns(k) || !s.allowed() {
		return ErrDenied
	}
	s.cancel()
	<-s.done
	return nil
}

// Read uses backpressure instead of a persistent output log or unbounded queue.
// Recheck after blocking so revocation discards even an already-read frame.
func (s *Session) Read(k Key, p []byte) (int, error) {
	if !s.owns(k) {
		return 0, ErrDenied
	}
	s.output.Lock()
	defer s.output.Unlock()
	if !s.allowed() {
		return 0, ErrDenied
	}
	frame := p[:min(len(p), frameBytes, s.outLeft)]
	if len(frame) == 0 {
		return 0, nil
	}
	n, err := s.pty.Read(frame)
	if n < 0 || n > len(frame) {
		clear(frame)
		s.cancel()
		return 0, io.ErrUnexpectedEOF
	}
	if !s.allowed() {
		clear(p[:n])
		return 0, ErrDenied
	}
	s.outLeft -= n
	if s.outLeft == 0 {
		s.cancel()
		return n, ErrLimit
	}
	if err != nil {
		s.cancel()
	}
	return n, err
}

// Only actual user input extends the idle deadline, not background output.
func (s *Session) Write(k Key, p []byte) (int, error) {
	if !s.owns(k) {
		return 0, ErrDenied
	}
	s.input.Lock()
	defer s.input.Unlock()
	if !s.allowed() {
		return 0, ErrDenied
	}
	if len(p) > frameBytes {
		return 0, ErrLimit
	}
	if len(p) > s.inLeft {
		s.cancel()
		return 0, ErrLimit
	}
	if len(p) == 0 {
		return 0, nil
	}
	n, err := s.pty.Write(p)
	if n < 0 || n > len(p) {
		s.cancel()
		return 0, io.ErrShortWrite
	}
	s.inLeft -= n
	// Close must interrupt a pending write. If revocation races with I/O,
	// report the bytes already accepted but never acknowledge success.
	if !s.allowed() {
		return n, ErrDenied
	}
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	if err != nil {
		s.cancel()
	} else if n > 0 {
		s.activity.Lock()
		s.last = time.Now()
		s.activity.Unlock()
	}
	return n, err
}

func (s *Session) Resize(k Key, cols, rows uint16) error {
	if !s.owns(k) {
		return ErrDenied
	}
	s.input.Lock()
	defer s.input.Unlock()
	if !s.allowed() {
		return ErrDenied
	}
	if cols == 0 || rows == 0 || cols > 500 || rows > 300 {
		return ErrLimit
	}
	p, ok := s.pty.(resizer)
	if !ok {
		return errors.ErrUnsupported
	}
	err := p.Resize(cols, rows)
	if !s.allowed() {
		return ErrDenied
	}
	return err
}
