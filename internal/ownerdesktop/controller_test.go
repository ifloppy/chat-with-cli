package ownerdesktop

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
)

type fakeScreen struct {
	ctx     context.Context
	frames  chan struct{}
	stopped chan struct{}
	inputs  atomic.Int32
}

func (d *fakeScreen) Frame(ctx context.Context) ([]byte, error) {
	select {
	case <-d.frames:
		return []byte{1}, nil
	case <-d.ctx.Done():
		return nil, context.Canceled
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
func (d *fakeScreen) Input(_ context.Context, _ Input) error { d.inputs.Add(1); return d.ctx.Err() }
func (d *fakeScreen) Done() <-chan struct{}                  { return d.ctx.Done() }
func (d *fakeScreen) Close()                                 { close(d.stopped) }

type fixture struct {
	r             Resource
	l             Lease
	used, revoked atomic.Bool
	disconnect    context.CancelFunc
	screen        *fakeScreen
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	d, err := deviceidentity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{}
	f.r = Resource{Enabled: true, OwnerID: "owner", Route: "id/" + d.ID(), ConnectionID: "device-conn", VerifiedKey: d.PublicKey()}
	f.l.Scope = Scope{f.r.OwnerID, f.r.Route, f.r.ConnectionID, "login", "grant"}
	f.l.ExpiresAt = time.Now().Add(time.Minute)
	f.l.Lifetime, f.disconnect = context.WithCancel(t.Context())
	t.Cleanup(f.disconnect)
	f.l.Allowed = func(s Scope) bool { return s == f.l.Scope && !f.revoked.Load() }
	f.l.Consume = func(s Scope) bool { return f.l.Allowed(s) && f.used.CompareAndSwap(false, true) }
	return f
}
func (f *fixture) start(ctx context.Context) (Device, error) {
	f.screen = &fakeScreen{ctx: ctx, frames: make(chan struct{}, 5), stopped: make(chan struct{})}
	return f.screen, nil
}
func wait(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("session survived cancellation")
	}
}

func TestOwnerDesktopRequiresIndependentConsent(t *testing.T) {
	for _, change := range []func(*fixture){
		func(f *fixture) { f.r.Enabled = false },
		func(f *fixture) { f.r.OwnerID = "guest" },
		func(f *fixture) { f.r.Route = "legacy" },
		func(f *fixture) { f.r.VerifiedKey = nil },
		func(f *fixture) { f.r.ConnectionID = "replaced" },
		func(f *fixture) { f.l.Scope.BrowserID = "" },
		func(f *fixture) { f.l.Scope.GrantID = "" },
		func(f *fixture) { f.l.ExpiresAt = time.Now().Add(time.Hour) },
		func(f *fixture) { f.l.ExpiresAt = time.Now() },
		func(f *fixture) { f.l.Allowed = nil },
		func(f *fixture) { f.l.Consume = nil },
		func(f *fixture) { f.disconnect() },
		func(f *fixture) { f.revoked.Store(true) },
	} {
		f := newFixture(t)
		change(f)
		if _, err := Open(t.Context(), f.r, f.l, f.start); err == nil || f.screen != nil {
			t.Fatal("invalid binding started a portal")
		}
	}
}

func TestOwnerDesktopBoundBrowser(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	c, err := Open(ctx, f.r, f.l, f.start)
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(t.Context(), f.r, f.l, f.start); err == nil {
		t.Fatal("grant reused")
	}
	s := f.l.Scope
	key := Input{Op: "key", Key: "a"}
	if c.Input(t.Context(), s, "unseen", key) == nil {
		t.Fatal("blind input")
	}
	next := func() string {
		f.screen.frames <- struct{}{}
		_, id, err := c.Frame(t.Context(), s)
		if err != nil || id == "" {
			t.Fatal("frame", err)
		}
		return id
	}
	first := next()
	for _, change := range []func(*Scope){
		func(b *Scope) { b.BrowserID += "2" },
		func(b *Scope) { b.UserID = "guest" },
		func(b *Scope) { b.GrantID += "2" },
		func(b *Scope) { b.ConnectionID += "2" },
		func(b *Scope) { b.Route += "2" },
	} {
		bad := s
		change(&bad)
		if raw, _, err := c.Frame(t.Context(), bad); err == nil || len(raw) != 0 || c.Input(t.Context(), bad, first, key) == nil || c.Stop(bad) {
			t.Fatal("foreign scope accepted")
		}
	}
	next()
	if c.Input(t.Context(), s, first, key) != nil {
		t.Fatal("in-flight frame rejected")
	}
	next()
	if c.Input(t.Context(), s, first, key) == nil || f.screen.inputs.Load() != 1 {
		t.Fatal("stale frame accepted")
	}
	if !c.Stop(s) {
		t.Fatal("owner stop")
	}
	wait(t, c.Done())
	wait(t, f.screen.stopped)
}

func TestOwnerDesktopRevocation(t *testing.T) {
	for _, mode := range []string{"expired", "disconnected", "revoked"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			if mode == "expired" {
				f.l.ExpiresAt = time.Now().Add(200 * time.Millisecond)
			}
			c, err := Open(t.Context(), f.r, f.l, f.start)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				if raw, _, err := c.Frame(t.Context(), f.l.Scope); err == nil || len(raw) != 0 {
					t.Error("frame survived revoke")
				}
			}()
			switch mode {
			case "disconnected":
				f.disconnect()
			case "revoked":
				f.revoked.Store(true)
			}
			wait(t, c.Done())
			wait(t, done)
			wait(t, f.screen.stopped)
		})
	}
}

func TestOwnerDesktopCancelledPrompt(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	_, err := Open(ctx, f.r, f.l, func(lifetime context.Context) (Device, error) {
		cancel()
		wait(t, lifetime.Done())
		return f.start(lifetime)
	})
	if err == nil {
		t.Fatal("accepted after prompt cancelled")
	}
	wait(t, f.screen.stopped)
}
