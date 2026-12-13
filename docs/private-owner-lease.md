# Private owner authorization and project terminal (local prototype)

**Off by default.** The private project terminal and experimental
[current desktop](private-owner-desktop.md) have separate, explicitly
registered routes. The public workbench, legacy Agent path,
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

## Project terminal

This is **not** unrestricted access to the operating system. The Linux
Agent pins one explicitly selected project from the authorized roots.
The project is mounted at its real path, not copied into a scratch area.
Owner approval allows interactive keyboard input. Modifying project files
is a **different signed permission**, off by default. Both sides must request
the same access and the local execution profile remains an upper bound.

For an already enrolled owner and signed OAuth device, the extra process
flags are:

- Relay: `--private-terminal --private-terminal-owner=<account-id> --private-terminal-device=id/<immutable-id>`
- Foreground Agent: `--private-terminal --private-terminal-owner=<account-id> --private-terminal-root=<absolute-project-directory>`
- Optional on **both** processes: `--private-terminal-write` for persistent
  changes only when the device already permits file writes.

Do not store passwords or bearer tokens in these flags. Use the private
account ID, not a username or invite. No setup, service or profile opts in.
Require pinned private HTTPS, the normal signed OAuth Agent connection and
a trusted operator: the Relay can see input and output. This is not E2EE.
The built-in community origin, public and legacy modes are not supported.

Sign in to `/admin`, then open `/account/private-terminal`, verify the account,
device and write scope, and choose **Request project terminal**. A foreground
operator must read the local request and type the displayed short code
within the decision window. Decline with any other response. Use **Stop
terminal** in the browser or Ctrl+C in the local Agent to terminate the
session. No reconnection, background service approval or renewal is offered.
A lost browser heartbeat closes the device PTY in approximately four seconds.
A new request always requires new consent.

The Agent currently requires configured approval, Linux amd64/arm64,
Landlock ABI 5+, a canonical authorized directory, Bash, bubblewrap,
systemd user scopes with resource controllers, and a foreground TTY.
All/none/protected profiles and line-redaction settings are not supported.
A private namespace has no host network, login scripts or real HOME.
The Agent does not create MCP task output/history; Bash starts with
HISTFILE=/dev/null. A selected project may itself contain sensitive files or
sockets. Programs can create their own files in a writable project. Choose
a trusted, narrow root and do not enter secrets.

## Local verification

```sh
GOPROXY=off go test -race -run '^TestPrivate(Owner|Terminal)' ./internal/oauthserver ./internal/agent ./cmd/chat-with-cli
CWC_PRIVATE_PTY_TEST=1 CWC_WORKBENCH_BROWSER_TEST=1 GOPROXY=off go test -count=1 -race -timeout=120s -run '^TestPrivatePTYBrowser$' ./internal/oauthserver
```

The opt-in test uses temporary project and state directories, Chromium,
Playwright, Vim, a TLS loopback Relay, actual administrator login and a
signed Agent WebSocket. Enrollment and the device decision are synthetic.
It checks both decline and approval, editing the real temporary project,
OAuth revocation, browser loss and logout. The local TTY prompt has a
separate pseudoterminal test. No production service or operator login
is needed for either test.
