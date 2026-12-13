// Package ownerdesktop scopes one fresh, local desktop consent to a single
// authenticated browser lease. It is not a public workbench or MCP capability.
package ownerdesktop

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"sync"
	"time"

	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
)

var errUnavailable = errors.New("owner desktop unavailable")

type Input struct {
	Op, Key      string
	X, Y, X2, Y2 int
}

// Device is one selected screen and its input channel. Close waits for cleanup.
// The provider must honor cancellation even while consent is pending.
type Device interface {
	Frame(context.Context) ([]byte, error)
	Input(context.Context, Input) error
	Done() <-chan struct{}
	Close()
}

type Start func(context.Context) (Device, error)

// Resource is independently enabled by an administrator. The trusted private
// transport, not the browser, supplies the verified live device identity.
type Resource struct {
	Enabled                      bool
	OwnerID, Route, ConnectionID string
	VerifiedKey                  ed25519.PublicKey
}

// Scope contains opaque server-side IDs, never a browser cookie or Agent token.
// The authorizer must reconstruct it from each authenticated request.
type Scope struct {
	UserID, Route, ConnectionID, BrowserID, GrantID string
}

// Lease must be minted once by a trusted private authorizer after a fresh
// browser confirmation. Cancel Lifetime on disconnect, replacement or revoke;
// Allowed also rechecks the owner, browser and resource at operation time.
type Lease struct {
	Scope     Scope
	ExpiresAt time.Time
	Lifetime  context.Context
	Consume   func(Scope) bool // atomically reject reused or superseded grants
	Allowed   func(Scope) bool
}

type Controller struct {
	lease             Lease
	ctx               context.Context
	cancel            context.CancelFunc
	done              chan struct{}
	device            Device
	frames, input     sync.Mutex
	mu                sync.Mutex
	current, previous receipt
}

type receipt struct {
	id string
	at time.Time
}

// Open consumes the request once. It never restores consent or opens another
// screen on failure. A cancelled HTTP open request also cancels the prompt,
// but a successful request's normal teardown must not kill the lease.
func Open(request context.Context, resource Resource, lease Lease, start Start) (*Controller, error) {
	s := lease.Scope
	id, err := deviceidentity.IDFromPublicKey(resource.VerifiedKey)
	ttl := time.Until(lease.ExpiresAt)
	if err != nil || !resource.Enabled || s.UserID == "" || s.UserID != resource.OwnerID ||
		s.Route != "id/"+id || s.Route != resource.Route || s.ConnectionID == "" || s.ConnectionID != resource.ConnectionID ||
		s.BrowserID == "" || s.GrantID == "" || ttl <= 0 || ttl > 5*time.Minute ||
		request == nil || request.Err() != nil || start == nil || lease.Lifetime == nil || lease.Lifetime.Err() != nil ||
		lease.Allowed == nil || lease.Consume == nil || !lease.Allowed(s) || !lease.Consume(s) {
		return nil, errUnavailable
	}
	ctx, cancel := context.WithDeadline(lease.Lifetime, lease.ExpiresAt)
	c := &Controller{lease: lease, ctx: ctx, cancel: cancel, done: make(chan struct{})}
	abort := context.AfterFunc(request, cancel)
	timer := time.AfterFunc(75*time.Second, cancel)
	go c.watch()
	d, err := start(ctx)
	detached := abort()
	timely := timer.Stop()
	if err != nil || d == nil || !detached || !timely || request.Err() != nil || ctx.Err() != nil || !lease.Allowed(s) {
		cancel()
		if d != nil {
			d.Close()
		}
		return nil, errUnavailable
	}
	c.device = d
	go func() {
		select {
		case <-ctx.Done():
		case <-d.Done():
		}
		cancel()
		d.Close()
		close(c.done)
	}()
	return c, nil
}

func (c *Controller) watch() {
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-t.C:
			if !c.lease.Allowed(c.lease.Scope) {
				c.cancel()
				return
			}
		}
	}
}

func (c *Controller) permits(s Scope) bool {
	if c == nil || c.ctx == nil || c.ctx.Err() != nil || s != c.lease.Scope {
		return false
	}
	if !time.Now().Before(c.lease.ExpiresAt) || !c.lease.Allowed(s) {
		c.cancel()
		return false
	}
	select {
	case <-c.device.Done():
		return false
	default:
		return c.ctx.Err() == nil
	}
}

// Frame returns a short-lived receipt so blind input cannot begin before this
// browser has obtained a frame. Allow one in-flight refresh during delivery.
func (c *Controller) Frame(ctx context.Context, s Scope) ([]byte, string, error) {
	if ctx == nil || ctx.Err() != nil || !c.permits(s) || !c.frames.TryLock() {
		return nil, "", errUnavailable
	}
	defer c.frames.Unlock()
	bounded, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	raw, err := c.device.Frame(bounded)
	if err != nil || len(raw) == 0 || len(raw) > 1<<20 || bounded.Err() != nil || !c.permits(s) {
		c.cancel()
		return nil, "", errUnavailable
	}
	r := receipt{rand.Text(), time.Now()}
	c.mu.Lock()
	c.previous, c.current = c.current, r
	c.mu.Unlock()
	return raw, r.id, nil
}

func (c *Controller) Input(ctx context.Context, s Scope, frameID string, in Input) error {
	if ctx == nil || ctx.Err() != nil || frameID == "" || !c.permits(s) || !c.input.TryLock() {
		return errUnavailable
	}
	defer c.input.Unlock()
	c.mu.Lock()
	r := c.current
	if frameID != r.id {
		r = c.previous
	}
	c.mu.Unlock()
	if frameID != r.id || time.Since(r.at) > 2*time.Second || !c.permits(s) {
		return errUnavailable
	}
	if c.device.Input(ctx, in) != nil || !c.permits(s) {
		return errUnavailable
	}
	return nil
}

// Stop need not obtain another frame or wait on an in-flight input operation.
func (c *Controller) Stop(s Scope) bool {
	if c == nil || c.cancel == nil || s != c.lease.Scope {
		return false
	}
	c.cancel()
	return true
}

func (c *Controller) Done() <-chan struct{} { return c.done }
