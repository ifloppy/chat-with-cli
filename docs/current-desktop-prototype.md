# Current desktop: device-only prototype (Linux Wayland)

This is **not** a public Relay capability. No flag, handler, browser route or
MCP method registers it. The invite-based dedicated desktop remains isolated.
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

## Reproduce without a real desktop

On Linux with Go dependencies cached, bubblewrap, D-Bus, PipeWire,
WirePlumber, Python 3, and GStreamer (including pipewiresrc/sink,
videotestsrc, videorate, videoscale, videoconvert, jpegenc and multipartmux):

```sh
bash scripts/test-current-desktop.sh
```

This runs a race-instrumented test under a separate process, network and
mount namespace. The bus and Portal replies are fixtures. Real PipeWire
streams carry only two generated color patterns; fake input events are checked
on that private bus. The test never opens the host bus, display, input devices,
user home, or network. A passing run does **not** establish physical KWin
consent, availability of stable serials or capture formats on a particular
machine, behavior on lock/hotplug, or an end-to-end remote session. Those gates,
a visible local end-session UI, and verified private ownership remain required
before wiring this backend to a user-facing route.
