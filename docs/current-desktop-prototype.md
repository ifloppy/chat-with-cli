# Current desktop: private controller prototype (Linux Wayland)

This is **not** a public Relay capability. No production flag, handler,
browser route or MCP method registers it. The invite-based dedicated desktop remains isolated.
No selection of an existing profile (including All), share, or workbench
grant enables this source.

The private `currentDesktopSource` in `internal/engine` needs a separately
enabled instance, local computer-control permission and a configured Agent
emergency-stop file. A future adapter must bind exactly one instance to the
device, require owner-only authorization on a trusted private transport, and
cancel the connection context on loss of the owner, browser session, grant or
device connection. Never send host pixels through the existing public Relay.
Local confirmation may take longer than today's workbench request deadline:
do not silently retry or restore consent.

`Start` uses a fresh, non-persistent XDG RemoteDesktop + ScreenCast session.
It accepts one monitor with a logical size, stable PipeWire serial, and both
pointer and keyboard permission. No saved MCP session or screen capture
fallback is used. A network- and display-isolated GStreamer subprocess receives
only the portal's PipeWire descriptor and selected serial. `Frame` returns a
bounded JPEG (up to 1280×800, 4 fps); `Input` supports movement, left click
and individual keys on the same session, not arbitrary commands. Only frame
retrieval renews the six-second lease. Input requires a frame no older than
two seconds. A five-minute hard limit, owner cancellation, compositor close,
local emergency stop or helper exit ends the session. `Close` waits for
cleanup. Screen and keyboard contents are sensitive: never log either.

## One browser, one selected screen

The unregistered `internal/ownerdesktop` controller accepts a separate
admin-enabled Resource, an owner Lease and a device Start callback. The
private authorizer must supply the actual verified Ed25519 key from the
current authenticated connection. The controller checks that the hashed
route matches, but does **not** authenticate the connection by itself.
The caller supplies a trusted, concurrency-safe atomic single-use Consume
callback plus an Allowed callback that revalidates the live owner session,
grant, device, and connection. Cancel the lifetime on revoke, disconnect,
logout or replacement. Do not construct these claims from HTTP form values.

Opening needs explicit browser confirmation followed by new on-device
consent. A cancelled request closes a pending prompt. The lease lasts at most
five minutes; the controller also rechecks authorization while idle.
Each delivered frame carries a random receipt. Input needs the same owner,
browser, device, connection and grant, plus a recent receipt for this screen;
one concurrent refresh is tolerated. Stop does not wait on a frame request.

## Local consent and stop (Linux Wayland)

The optional `Engine.RequestPrivateDesktop` gate requires the local computer
control permission, an emergency stop path, and independent private-desktop
opt-in on an authenticated owner connection. It takes the identity and
connection token only for signing. The Qt child receives the displayable
challenge on a pipe, never the token, signing key or browser credentials.
Its environment is rebuilt for the active user's own Wayland socket. The
child requires /usr/bin/python3 with system PySide6 (Qt Core and Widgets).
A missing helper, display, or user confirmation fails closed.

Reject is initially focused. Explicit approval releases one signed answer to
the Agent. The broker must verify it and supply a matching owner lease before
`Open` presents the system chooser. A declined or unanswered chooser never
produces a frame. The approval window switches to a local stop control and
must keep reporting its visibility. Stop, close, minimize/hide, helper exit,
two seconds without a heartbeat during sharing, or the end of the enrolled
connection cancels the stream. The operator must also cancel the parent
context on changes of authentication or device policy.

Production integration must still reserve exclusive control (including
against concurrent automation) before prompting, and verify on the actual
compositor that the owner can see and use the stop button. A Qt keep-above
hint and an exposed window do not prove physical visibility or prevent other
programs with input control from acting as the user.

## Reproduce without a real desktop

On Linux with Go dependencies cached, bubblewrap, D-Bus, PipeWire,
WirePlumber, Python 3, and GStreamer (including pipewiresrc/sink,
videotestsrc, videorate, videoscale, videoconvert, jpegenc and multipartmux):

```sh
GOPROXY=off go test -race ./internal/ownerdesktop
bash scripts/test-current-desktop.sh
bash scripts/test-current-desktop.sh --browser
bash scripts/test-current-desktop.sh --consent
```

The script runs a race-instrumented test under a separate process, network and
mount namespace. The bus and Portal replies are fixtures. Real PipeWire
streams carry only two generated color patterns; fake input events are checked
on that private bus. The test never opens the host bus, display, input devices,
user profile or external network.

The optional browser pass also needs Chromium at
`/usr/lib/chromium/chromium`, Node, and the bundled Playwright driver from
Python Playwright (or set `CWC_TEST_PLAYWRIGHT_DRIVER` to its package
directory). It mounts that driver, font configuration and the test script read-only,
then runs a sandboxed headless Chromium on the private loopback. A test-only
HTTP adapter with a synthetic owner login connects directly to the controller.
It does not register with the real Relay, Agent WebSocket or private OAuth.
No real browser profile, host screen or physical input is used.

The optional consent pass requires PySide6, QtTest and the Qt offscreen
plugin. Offscreen automation is supplied only by the test binary in the
private namespace. It exercises the real Qt buttons, signatures, the mock
chooser, generated video, and local stop, hiding and timeout handling.
It does not launch a live Wayland window.

A passing run does **not** establish physical KWin
consent, availability of stable serials or capture formats on a particular
machine, behavior on lock/hotplug, or an end-to-end remote session. Those gates,
real local end-session visibility, and verified private ownership remain required
before wiring this backend to a user-facing route.
