package workbenchterm

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// Deliberately no shell or process. The provider only returns in-memory I/O.
type fakeRunner struct {
	term    io.ReadWriteCloser
	started int
	onStart func()
}

func (r *fakeRunner) StartIsolated(context.Context, Scope) (io.ReadWriteCloser, error) {
	r.started++
	if r.onStart != nil {
		r.onStart()
	}
	return r.term, nil
}

type fakePTY struct {
	io.Reader
	input  bytes.Buffer
	closed atomic.Int32
}

func (p *fakePTY) Write(b []byte) (int, error) { return p.input.Write(b) }
func (p *fakePTY) Close() error {
	p.closed.Add(1)
	if c, ok := p.Reader.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

type sizedPTY struct {
	*fakePTY
	cols, rows uint16
}

func (p *sizedPTY) Resize(c, r uint16) error { p.cols, p.rows = c, r; return nil }

func invited() Grant {
	return Grant{
		Scope:     Scope{"browser-handle", "guest", "terminal-grant", "device-route"},
		ExpiresAt: time.Now().Add(time.Hour), StillAllowed: func(Scope) bool { return true },
	}
}

func openFake(t *testing.T, g Grant, p io.ReadWriteCloser) (*Session, Key) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	s, err := Open(ctx, g, &fakeRunner{term: p})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); <-s.Done() })
	return s, Key{Scope: g.Scope, ID: s.ID()}
}

func TestRejectUnavailableAndRevoked(t *testing.T) {
	g := invited()
	if _, err := Open(t.Context(), g, nil); !errors.Is(err, ErrDenied) {
		t.Fatal("missing isolation provider was accepted")
	}
	r := &fakeRunner{term: &fakePTY{}}
	for _, invalidate := range []func(*Grant){
		func(g *Grant) { g.GrantID = "" },
		func(g *Grant) { g.UserID = "" },
		func(g *Grant) { g.BrowserID = "" },
		func(g *Grant) { g.Route = "" },
		func(g *Grant) { g.ExpiresAt = time.Now() },
		func(g *Grant) { g.StillAllowed = nil },
		func(g *Grant) { g.StillAllowed = func(Scope) bool { return false } },
	} {
		invalid := g
		invalidate(&invalid)
		if _, err := Open(t.Context(), invalid, r); !errors.Is(err, ErrDenied) || r.started != 0 {
			t.Fatal("unauthorized session reached the provider")
		}
	}
	allowed := true
	g.StillAllowed = func(Scope) bool { return allowed }
	r.onStart = func() { allowed = false }
	if _, err := Open(t.Context(), g, r); !errors.Is(err, ErrDenied) || r.term.(*fakePTY).closed.Load() != 1 {
		t.Fatal("revocation during startup must close the provider")
	}
}

func TestSessionBindingAndResize(t *testing.T) {
	p := &sizedPTY{fakePTY: &fakePTY{Reader: strings.NewReader("ready")}}
	s, k := openFake(t, invited(), p)
	other, _ := openFake(t, invited(), &fakePTY{})
	buf := make([]byte, 12)
	for _, change := range []func(*Key){
		func(k *Key) { k.UserID = "stranger" },
		func(k *Key) { k.UserID = "owner" },
		func(k *Key) { k.BrowserID = "another-browser" },
		func(k *Key) { k.GrantID = "replacement-share" },
		func(k *Key) { k.Route = "another-device" },
		func(k *Key) { k.ID = "mcp-task-id" },
		func(k *Key) { k.ID = other.ID() },
	} {
		wrong := k
		change(&wrong)
		_, readErr := s.Read(wrong, buf)
		_, writeErr := s.Write(wrong, []byte("bad"))
		if readErr != ErrDenied || writeErr != ErrDenied || s.Resize(wrong, 80, 24) != ErrDenied || s.Stop(wrong) != ErrDenied {
			t.Fatal("wrong session reached a terminal")
		}
	}
	if n, err := s.Read(k, buf); err != nil || string(buf[:n]) != "ready" {
		t.Fatalf("read: %q, %v", buf[:n], err)
	}
	if _, err := s.Write(k, []byte("good")); err != nil || p.input.String() != "good" {
		t.Fatalf("write: %q, %v", p.input.String(), err)
	}
	if s.Resize(k, 0, 40) != ErrLimit || s.Resize(k, 100, 40) != nil || p.cols != 100 || p.rows != 40 {
		t.Fatal("resize did not honor bounds/provider")
	}
	if s.Stop(k) != nil || p.closed.Load() != 1 {
		t.Fatal("stop did not close the provider exactly once")
	}
	if _, err := s.Write(k, []byte("late")); err != ErrDenied {
		t.Fatal("closed session accepted input")
	}
}

func TestBoundedTerminalIO(t *testing.T) {
	p := &fakePTY{Reader: strings.NewReader("data")}
	s, k := openFake(t, invited(), p)
	if s.Resize(k, 80, 25) != errors.ErrUnsupported {
		t.Fatal("resize must not silently succeed on unsupported providers")
	}
	if _, err := s.Write(k, make([]byte, frameBytes+1)); err != ErrLimit || p.input.Len() != 0 {
		t.Fatal("oversized input reached provider")
	}
	s.outLeft = 3
	buf := make([]byte, 32)
	if n, err := s.Read(k, buf); n != 3 || err != ErrLimit || string(buf[:n]) != "dat" {
		t.Fatalf("output cap: %d bytes, %v", n, err)
	}
	<-s.Done()
}

func TestBoundedLifetimeInput(t *testing.T) {
	p := &fakePTY{}
	s, key := openFake(t, invited(), p)
	s.inLeft = 3
	if n, err := s.Write(key, []byte("ok")); n != 2 || err != nil {
		t.Fatalf("first write: %d bytes, %v", n, err)
	}
	if n, err := s.Write(key, []byte("no")); n != 0 || err != ErrLimit || p.input.String() != "ok" {
		t.Fatalf("cumulative input limit: %d bytes, %v", n, err)
	}
	<-s.Done()
}

func TestSuspendedReadAndSessionLifetime(t *testing.T) {
	for _, reason := range []string{"disconnect", "revoke", "expiry", "idle", "absolute"} {
		t.Run(reason, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var revoked atomic.Bool
				g := invited()
				g.StillAllowed = func(Scope) bool { return !revoked.Load() }
				if reason == "expiry" {
					g.ExpiresAt = time.Now().Add(time.Second)
				}
				reader, writer := io.Pipe()
				defer writer.Close()
				p := &fakePTY{Reader: reader}
				s, err := Open(ctx, g, &fakeRunner{term: p})
				if err != nil {
					t.Fatal(err)
				}
				k := Key{g.Scope, s.ID()}
				read := make(chan error, 1)
				go func() { _, err := s.Read(k, make([]byte, 16)); read <- err }()
				synctest.Wait()
				switch reason {
				case "disconnect":
					cancel()
				case "revoke":
					revoked.Store(true)
					time.Sleep(2 * recheck)
				case "expiry":
					time.Sleep(2 * time.Second)
				case "idle":
					time.Sleep(idleTimeout + recheck)
				case "absolute":
					for elapsed := time.Duration(0); elapsed < maxLifetime; elapsed += time.Minute {
						if _, err := s.Write(k, []byte("x")); err != nil {
							t.Fatal("active session ended early", err)
						}
						time.Sleep(time.Minute)
					}
				}
				synctest.Wait()
				if p.closed.Load() != 1 || <-read != ErrDenied {
					t.Fatal("terminal did not close and unblock read")
				}
			})
		})
	}
}

func TestWrongKeyDoesNotQueueBehindBlockedRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		reader, writer := io.Pipe()
		defer writer.Close()
		s, key := openFake(t, invited(), &fakePTY{Reader: reader})
		valid := make(chan error, 1)
		go func() { _, err := s.Read(key, make([]byte, 8)); valid <- err }()
		synctest.Wait() // no bytes available; the legitimate read owns the lock

		wrong := key
		wrong.BrowserID = "another-browser"
		denied := make(chan error, 1)
		go func() { _, err := s.Read(wrong, make([]byte, 8)); denied <- err }()
		synctest.Wait()
		select {
		case err := <-denied:
			if err != ErrDenied {
				t.Fatalf("wrong caller got %v", err)
			}
		default:
			t.Fatal("wrong caller queued behind a legitimate blocking read")
		}
		if _, err := writer.Write([]byte("ok")); err != nil || <-valid != nil {
			t.Fatal("rejection interrupted the valid read")
		}
	})
}

type writeCallbackPTY struct {
	*fakePTY
	afterWrite func()
}

func (p *writeCallbackPTY) Write(data []byte) (int, error) {
	n, err := p.fakePTY.Write(data)
	p.afterWrite()
	return n, err
}

func TestWriteDoesNotAcknowledgeRevokedSession(t *testing.T) {
	var revoked atomic.Bool
	g := invited()
	g.StillAllowed = func(Scope) bool { return !revoked.Load() }
	p := &writeCallbackPTY{fakePTY: &fakePTY{}, afterWrite: func() { revoked.Store(true) }}
	s, k := openFake(t, g, p)
	if n, err := s.Write(k, []byte("noop")); n != 4 || err != ErrDenied {
		t.Fatalf("provider wrote %d bytes; missing revocation error: %v", n, err)
	}
	<-s.Done()
	if p.closed.Load() != 1 {
		t.Fatal("terminal not closed after revocation")
	}
	if n, err := s.Write(k, []byte("late")); n != 0 || err != ErrDenied {
		t.Fatal("terminal accepted a second write after revocation")
	}
}

type invalidCountReader struct{}

func (invalidCountReader) Read(p []byte) (int, error) {
	copy(p, "opaque")
	return len(p) + 1, nil
}

func TestRejectInvalidProviderRead(t *testing.T) {
	p := &fakePTY{Reader: invalidCountReader{}}
	s, k := openFake(t, invited(), p)
	if n, err := s.Read(k, nil); n != 0 || err != nil {
		t.Fatalf("empty read called the provider: %d, %v", n, err)
	}
	buf := make([]byte, 12)
	if n, err := s.Read(k, buf); n != 0 || err != io.ErrUnexpectedEOF || !bytes.Equal(buf, make([]byte, len(buf))) {
		t.Fatalf("malformed provider frame was not discarded: %d, %v", n, err)
	}
	<-s.Done()
}
