package deviceidentity

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"time"
)

// These are distinct consent purposes, not MCP or workbench methods.
const (
	OwnerShell     = "owner-shell-v1"
	HostShell      = "host-shell-v1"
	CurrentDesktop = "current-desktop-v1"
	HostDesktop    = "host-desktop-v1"
)

// OwnerChallenge contains only server-issued opaque IDs. No bearer, session
// cookie or reusable credential is sent in either direction.
type OwnerChallenge struct {
	Origin, Purpose                                  string
	OwnerID, Route, ConnectionID, BrowserID, GrantID string
	AllowInput, ProjectWrite                         bool
	ConfirmBy, ExpiresAt                             int64
}

// OwnerDecision is provided only by the local trusted consent UI. It is not
// a remote request type. The user must approve this specific challenge.
type OwnerDecision struct {
	Approved        bool
	Shown           OwnerChallenge // immutable fields shown at the time of this decision
	Origin, Purpose string
	AllowInput      bool
}

type OwnerProof struct {
	Fingerprint, Signature string
}

func (c OwnerChallenge) valid(pub ed25519.PublicKey, now int64) bool {
	id, err := IDFromPublicKey(pub)
	origin, e := url.Parse(c.Origin)
	return err == nil && e == nil && origin.Scheme == "https" && origin.Hostname() != "" && c.Origin == "https://"+origin.Host &&
		(c.Purpose == OwnerShell || (c.Purpose == HostShell || c.Purpose == HostDesktop || c.Purpose == CurrentDesktop) && c.AllowInput) &&
		(!c.ProjectWrite || c.Purpose == OwnerShell && c.AllowInput) &&
		c.OwnerID != "" && c.Route == "id/"+id && c.ConnectionID != "" && c.BrowserID != "" && c.GrantID != "" &&
		c.ConfirmBy > now && c.ConfirmBy <= now+75 && c.ExpiresAt >= c.ConfirmBy && c.ExpiresAt <= now+300
}

// CanApprove rejects a malformed or expired request before prompting locally.
// The signer still checks the exact displayed challenge again after approval.
func (c OwnerChallenge) CanApprove(pub ed25519.PublicKey) bool {
	return c.valid(pub, time.Now().Unix())
}

func (c OwnerChallenge) message(fingerprint string) []byte {
	// Separate Ed25519 domain: never an Agent connection or authorization proof.
	b, _ := json.Marshal(c)
	return []byte("chat-with-cli-private-owner-consent-v1\n" + fingerprint + "\n" + string(b))
}

func (i *Identity) ApproveOwnerChallenge(c OwnerChallenge, decision OwnerDecision, token string) (OwnerProof, error) {
	if !decision.Approved || decision.Shown != c || decision.Origin != c.Origin || decision.Purpose != c.Purpose || decision.AllowInput != c.AllowInput ||
		token == "" || !c.valid(i.PublicKey(), time.Now().Unix()) {
		return OwnerProof{}, errors.New("private owner control not approved")
	}
	fingerprint := TokenFingerprint(token)
	sig := ed25519.Sign(i.private, c.message(fingerprint))
	return OwnerProof{Fingerprint: fingerprint, Signature: base64.RawURLEncoding.EncodeToString(sig)}, nil
}

func (c OwnerChallenge) Verify(pub ed25519.PublicKey, proof OwnerProof) bool {
	if len(proof.Fingerprint) != 64 || len(proof.Signature) != base64.RawURLEncoding.EncodedLen(ed25519.SignatureSize) || !c.valid(pub, time.Now().Unix()) {
		return false
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(proof.Signature)
	return err == nil && ed25519.Verify(pub, c.message(proof.Fingerprint), sig)
}
