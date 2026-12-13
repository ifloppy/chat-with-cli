# Private owner authorization (unregistered)

This is an authorization layer, **not a live remote-access route**. A zero
configuration authorizes nothing. The public workbench, legacy Agent path,
MCP grants, invites and profiles (including All) do not opt in. No database
changes or new persisted sessions are required.

1. An operator must independently provision an exact owner, immutable
   device route and purpose. Shell write permission is separate. Current
   desktop includes keyboard/pointer control. The Relay must use HTTPS,
   pinned private mode and the single-writer state lease; legacy Agent
   migration must be off.
2. Prepare a short-lived request against the owner's active administrator
   login and online connection. No more than 15 minutes may have elapsed
   since reauthentication. Recovery sessions are never eligible.
3. Accept the exact displayed scope on a bounded same-origin form POST
   with the original login and a private synchronizer token. Only then
   deliver the challenge to the device. Never serialize the request object.
4. The device must independently opt in. Its trusted local UI must provide
   a fresh approval for the exact displayed challenge. The local signer
   binds the proof to the device key, Agent token fingerprint, purpose,
   input permission, owner, browser, grant, connection and expiration.
   Verify it against the same live signed OAuth socket. A connection proof
   is not a consent proof. Allow 75 seconds for confirmation, five minutes
   total; never silently renew or restore.
5. Consume the approved grant once. Require the exact browser again for
   each fixed action and recheck before returning data. The ephemeral
   lifetime ends on cancellation, logout, disabled capability, expired
   token, device/owner change, socket replacement or server shutdown.
   Cancel it on local stop, provider exit, resource removal or access loss.
   No browser-provided RPC names or filesystem paths are authorization.

Before any rollout, implement and review the private device consent UI,
bounded authenticated transport, exclusivity and quota accounting, secure
local stop and disconnect handling. Keep the private authorizer outside
production routing in the meantime. The browser media test and the shell
fixture are separate checks, not a released end-to-end product.

```sh
GOPROXY=off go test -race -count=3 -run '^TestPrivateOwner' ./internal/oauthserver
```

These tests use disposable account/session records, a TLS loopback listener,
the normal OAuth Agent challenge and a real WebSocket. The device decision
is simulated; no user desktop or shell is opened.
