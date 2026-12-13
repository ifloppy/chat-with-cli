//go:build linux && !android

package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/ifloppy/chat-with-cli/internal/deviceidentity"
	"github.com/ifloppy/chat-with-cli/internal/engine"
	"github.com/ifloppy/chat-with-cli/internal/ownerdesktop"
	"github.com/ifloppy/chat-with-cli/internal/protocol"
)

var errOwnerDesktop = errors.New("private desktop unavailable; verify the signed private device, local approval, and Wayland session")

// A separate one-shot socket, never a second RPC surface on the MCP Agent.
// The enrolled device must be offline before switching. Never auto-reconnect
// or interrupt an ordinary connection to make room.
func (c *Client) runPrivateDesktop(parent context.Context, endpoint string) error {
	u, err := url.Parse(c.URL)
	profile := c.Engine.Config()
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || strings.TrimSuffix(c.URL, "/") != "https://"+u.Host ||
		c.TokenProvider == nil || c.Token != "" || c.Identity == nil || c.Identity.ID() != c.DeviceID || c.AuthorizeRequest != nil ||
		c.PrivateDesktop.OwnerID == "" || c.PrivateTerminal != nil || len(c.Workbench) > 0 || !profile.AllowComputerControl ||
		!profile.AllowScreen || strings.TrimSpace(profile.KillSwitchPath) == "" {
		return errOwnerDesktop
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	token, err := c.TokenProvider(ctx)
	if err != nil || token == "" {
		return errOwnerDesktop
	}
	resource, err := agentResourceForEndpoint(endpoint)
	if err != nil {
		return errOwnerDesktop
	}
	nonce, err := fetchAgentChallenge(ctx, resource, token)
	if err != nil {
		return errOwnerDesktop
	}
	proof, err := c.Identity.SignProof(resource, token, nonce)
	if err != nil {
		return errOwnerDesktop
	}
	h := http.Header{}
	h.Set("Authorization", "Bearer "+token)
	h.Set(deviceidentity.HeaderChallenge, nonce)
	h.Set(deviceidentity.HeaderProof, proof)
	dialCtx, stop := context.WithTimeout(ctx, agentDialTimeout)
	// No redirects, and no fall back to the ordinary Agent WS path.
	httpClient := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	conn, response, err := websocket.Dial(dialCtx, endpoint+protocol.DesktopSocketSuffix, &websocket.DialOptions{HTTPClient: httpClient, HTTPHeader: h})
	stop()
	if err != nil {
		if response != nil && response.StatusCode == http.StatusConflict {
			return errors.New("device already connected; stop the other Agent yourself before switching to private desktop")
		}
		return errOwnerDesktop
	}
	defer conn.CloseNow()
	if response == nil || len(response.Header.Values(protocol.DesktopConnectionHeader)) != 1 {
		return errOwnerDesktop
	}
	connection := response.Header.Get(protocol.DesktopConnectionHeader)
	if len(connection) != 32 {
		return errOwnerDesktop
	}
	conn.SetReadLimit(protocol.MaxDesktopRequest + 512)
	capabilities, _ := json.Marshal(protocol.AgentCapabilities{Features: []string{protocol.OwnerDesktopMethod}})
	hello, _ := json.Marshal(protocol.Request{ID: protocol.NewID(), Method: "agent_hello", Args: capabilities})
	if err := conn.Write(ctx, websocket.MessageText, hello); err != nil {
		return errOwnerDesktop
	}
	incoming := make(chan protocol.Request, 4)
	// Detect disconnects even when the owner is still reading the local prompt.
	go func() {
		defer cancel()
		for {
			_, raw, err := conn.Read(ctx)
			var r protocol.Request
			if err != nil || json.Unmarshal(raw, &r) != nil || r.ID == "" || len(r.ID) > 64 || r.Method != protocol.OwnerDesktopMethod || len(r.Args) > protocol.MaxDesktopRequest {
				return
			}
			select {
			case incoming <- r:
			default:
				return
			}
		}
	}()
	binding := engine.PrivateDesktopBinding{Enabled: true, Origin: "https://" + u.Host, OwnerID: c.PrivateDesktop.OwnerID, ConnectionID: connection, Active: func() bool { return ctx.Err() == nil }}
	var consent *engine.PrivateDesktopConsent
	var controller *ownerdesktop.Controller
	var approved deviceidentity.OwnerChallenge
	var scope ownerdesktop.Scope
	var finished atomic.Bool
	for {
		select {
		case <-ctx.Done():
			if finished.Load() {
				return nil
			}
			return errOwnerDesktop
		case req := <-incoming:
			var f protocol.DesktopFrame
			decoder := json.NewDecoder(bytes.NewReader(req.Args))
			decoder.DisallowUnknownFields()
			if decoder.Decode(&f) != nil || decoder.Decode(new(any)) != io.EOF || !f.Valid() || finished.Load() {
				return errOwnerDesktop
			}
			ch := f.Scope
			if ch.Purpose != deviceidentity.CurrentDesktop || ch.Origin != binding.Origin || ch.OwnerID != binding.OwnerID || ch.Route != "id/"+c.DeviceID || ch.ConnectionID != connection {
				return errOwnerDesktop
			}
			var reply protocol.DesktopReply
			switch f.Op {
			case protocol.DesktopConsent:
				if consent != nil {
					return errOwnerDesktop
				}
				consent, err = c.Engine.RequestPrivateDesktop(ctx, binding, ch, c.Identity, token)
				if err != nil {
					return errOwnerDesktop
				}
				defer consent.Close()
				p, ok := consent.Proof()
				if !ok {
					return errOwnerDesktop
				}
				reply.Proof = &p
				approved = ch
				go func(d *engine.PrivateDesktopConsent) {
					<-d.Done()
					if !finished.Load() {
						cancel()
					}
				}(consent)
			case protocol.DesktopOpen:
				if consent == nil || controller != nil || ch != approved {
					return errOwnerDesktop
				}
				scope = ownerdesktop.Scope{UserID: ch.OwnerID, Route: ch.Route, ConnectionID: ch.ConnectionID, BrowserID: ch.BrowserID, GrantID: ch.GrantID}
				resource := ownerdesktop.Resource{Enabled: true, OwnerID: ch.OwnerID, Route: ch.Route, ConnectionID: connection, VerifiedKey: c.Identity.PublicKey()}
				var consumed atomic.Bool
				lease := ownerdesktop.Lease{Scope: scope, Lifetime: ctx, ExpiresAt: time.Unix(ch.ExpiresAt, 0),
					Allowed: func(s ownerdesktop.Scope) bool { return s == scope && ctx.Err() == nil && !finished.Load() },
					Consume: func(s ownerdesktop.Scope) bool { return s == scope && consumed.CompareAndSwap(false, true) }}
				controller, err = consent.Open(ctx, resource, lease)
				if err != nil {
					return errOwnerDesktop
				}
			default:
				if controller == nil || ch != approved {
					return errOwnerDesktop
				}
				switch f.Op {
				case protocol.DesktopView:
					reply.JPEG, reply.Receipt, err = controller.Frame(ctx, scope)
				case protocol.DesktopInput:
					err = controller.Input(ctx, scope, f.Receipt, ownerdesktop.Input{Op: f.Event, Key: f.Key, X: f.X, Y: f.Y})
				case protocol.DesktopStop:
					finished.Store(true)
					controller.Stop(scope)
					consent.Close()
				default:
					return errOwnerDesktop
				}
				if err != nil {
					return errOwnerDesktop
				}
			}
			raw, err := json.Marshal(reply)
			if err != nil || len(raw) > 2<<20 || ctx.Err() != nil {
				return errOwnerDesktop
			}
			out, _ := json.Marshal(protocol.Response{ID: req.ID, Result: raw})
			writeCtx, end := context.WithTimeout(ctx, 3*time.Second)
			err = conn.Write(writeCtx, websocket.MessageText, out)
			end()
			if err != nil {
				return errOwnerDesktop
			}
			if finished.Load() {
				select {
				case <-ctx.Done():
				case <-time.After(time.Second):
				}
				return nil
			}
		}
	}
}
