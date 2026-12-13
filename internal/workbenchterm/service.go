package workbenchterm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/protocol"
)

// Relay-side authorization is live, not a transferable session token. If
// the Relay stops forwarding authorized polls, the local lease times out
// even while the WebSocket connection itself remains healthy.
const browserLease = 3 * time.Second

type Request struct {
	Operation  string
	ID         string
	Data       []byte
	Cols, Rows uint16
}

type Reply struct {
	ID   string
	Data []byte
}

func (r Request) Valid() bool {
	switch r.Operation {
	case "open":
		return r.ID == "" && len(r.Data) == 0 && r.Cols == 0 && r.Rows == 0
	case "write":
		return r.ID != "" && len(r.Data) > 0 && len(r.Data) <= 8192 && r.Cols == 0 && r.Rows == 0
	case "resize":
		return r.ID != "" && len(r.Data) == 0 && r.Cols >= 10 && r.Cols <= 500 && r.Rows >= 3 && r.Rows <= 300
	case "read", "stop":
		return r.ID != "" && len(r.Data) == 0 && r.Cols == 0 && r.Rows == 0
	}
	return false
}

// Service is scoped to one enrolled Agent. One pending or active terminal
// at a time bounds process count even across simultaneous guest requests.
type Service struct {
	mu     sync.Mutex
	runner IsolatedRunner
	active *activeTerminal
}

type activeTerminal struct {
	session        *Session
	scope          protocol.WorkbenchScope
	cancel         context.CancelFunc
	output         chan []byte
	last           atomic.Int64
	started        time.Time
	input, reading atomic.Bool
}

func NewService(runner IsolatedRunner) *Service { return &Service{runner: runner} }

func (a *activeTerminal) authorized() bool {
	return time.Since(a.started)-time.Duration(a.last.Load()) < browserLease
}

func (a *activeTerminal) pump() {
	for {
		data := make([]byte, 8192)
		n, err := a.session.Read(Key{a.session.grant.Scope, a.session.ID()}, data)
		if n > 0 {
			select {
			case a.output <- data[:n]:
			case <-a.session.Done():
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func (s *Service) clear(a *activeTerminal) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active == a {
		s.active = nil
	}
}

func (s *Service) open(parent context.Context, binding protocol.WorkbenchScope) (json.RawMessage, error) {
	s.mu.Lock()
	if s.active != nil || s.runner == nil {
		s.mu.Unlock()
		return nil, ErrDenied
	}
	ctx, cancel := context.WithCancel(parent)
	a := &activeTerminal{scope: binding, cancel: cancel, output: make(chan []byte, 2), started: time.Now()}
	s.active = a
	s.mu.Unlock()
	scope := Scope{BrowserID: binding.BrowserID, UserID: binding.UserID, GrantID: binding.GrantID, Route: binding.Route}
	session, err := Open(ctx, Grant{Scope: scope, ExpiresAt: binding.ExpiresAt, StillAllowed: func(b Scope) bool { return scope == b && a.authorized() }}, s.runner)
	if err != nil {
		cancel()
		s.clear(a)
		return nil, err
	}
	s.mu.Lock()
	a.session = session
	s.mu.Unlock()
	go a.pump()
	go func() {
		<-session.Done()
		cancel()
		s.clear(a)
	}()
	return json.Marshal(Reply{ID: session.ID()})
}

func (s *Service) Handle(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
	binding, ok := protocol.WorkbenchScopeFrom(ctx)
	if !ok || len(raw) > 16<<10 {
		return nil, ErrDenied
	}
	var req Request
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF || !req.Valid() {
		return nil, ErrDenied
	}
	if req.Operation == "open" {
		return s.open(ctx, binding)
	}
	s.mu.Lock()
	a := s.active
	if a == nil || a.session == nil || a.session.ID() != req.ID || a.scope != binding || !a.authorized() {
		s.mu.Unlock()
		return nil, ErrDenied
	}
	s.mu.Unlock()
	k := Key{a.session.grant.Scope, req.ID}
	if !a.session.allowed() {
		return nil, ErrDenied
	}
	reply := Reply{ID: req.ID}
	switch req.Operation {
	case "stop":
		a.cancel()
		<-a.session.Done()
		s.clear(a)
		return json.Marshal(reply)
	case "read":
		if !a.reading.CompareAndSwap(false, true) {
			return nil, ErrLimit
		}
		defer a.reading.Store(false)
		a.last.Store(int64(time.Since(a.started)))
		select {
		case reply.Data = <-a.output:
		case <-time.After(300 * time.Millisecond):
		case <-a.session.Done():
			return nil, ErrDenied
		case <-ctx.Done():
			return nil, ErrDenied
		}
	case "write", "resize":
		if !a.input.CompareAndSwap(false, true) {
			return nil, ErrLimit
		}
		defer a.input.Store(false)
		deadline := time.AfterFunc(2*time.Second, a.cancel)
		defer deadline.Stop()
		if req.Operation == "resize" {
			if err := a.session.Resize(k, req.Cols, req.Rows); err != nil {
				return nil, err
			}
		} else if _, err := a.session.Write(k, req.Data); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("unsupported terminal action")
	}
	if !a.session.allowed() {
		return nil, ErrDenied
	}
	return json.Marshal(reply)
}
