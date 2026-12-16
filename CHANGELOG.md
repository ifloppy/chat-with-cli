# Changelog

## Unreleased

## 0.1.0-alpha.27 · 2026-12-16

- Document MCP file-tool limits in the schema: text reads default to 64 KiB with a stock 256 KiB cap; the 8 MiB write budget covers the encoded JSON request, not the file size.

- Add opt-in, owner-only browser file upload up to 32 MiB with device-confirmed progress and atomic no-overwrite publication. The Agent verifies the complete checksum before making the file visible.

- Add owner-only browser CPU and memory snapshots and opt-in browsing of approved Linux/Termux folders. Requires a compatible Agent; older clients remain connected.

## 0.1.0-alpha.26 · 2026-12-16

- Add [direct Termux:API clipboard writes](docs/android-computer-use.md#clipboard-using-termuxapi)
  after local opt-in. The Android Agent invokes the official helper via stdin,
  without the CWC companion APK or a per-write tap. Existing owner/OAuth and
  computer-control permissions stay in force. The separately paired APK mode
  remains available; failures never switch between backends.

## 0.1.0-alpha.25 · 2026-12-15

- Add [owner-only Android clipboard writes](docs/android-computer-use.md#one-shot-write-only-clipboard)
  via `computer_clipboard_set`. Requires the companion APK and explicit local
  pairing and arming. No clipboard read, auto-paste or submit. Experimental:
  accepting the Android API call is not a guarantee of OS policy or paste.
- Concurrent MCP sessions no longer wait for a long-running request billed to
  the same account. Admission reserves input bytes and settles actual HTTP and
  Agent payload bytes. Existing OAuth, share, owner, and quota checks remain.
- Conflicting interactive input, simultaneous writes to the same file and
  conflicting writes to a PTY return busy rather than racing. Independent
  calls, reads and waits stay concurrent. Update both Relay and Agent.

## 0.1.0-alpha.24 · 2026-12-13

- Make the local CWC confirmation click optional for [Host terminal](docs/host-terminal.md)
  and [Current desktop](docs/host-desktop.md). Run `cwc agent approval` on the device
  to see both settings. Set each permission separately to `auto` or `ask`.
- The default is `ask`. Opt-in belongs to the existing owner, enrolled device,
  site, and capability. Switching to `ask` ends automatic grants and restores the
  confirmation step. The device still shows a Stop control. Current desktop
  still requires the Wayland screen picker.
- Website sign-in and existing owner/device checks remain in place. No links or
  invitations gain host access. Upgrade the Relay and Agent together.

## 0.1.0-alpha.23 · 2026-12-13

- Reuse the owner's valid website login for [Host terminal](docs/host-terminal.md)
  and [Current desktop](docs/host-desktop.md). No repeated password or pairing
  code. Expired sessions return to normal sign-in.
- Each request still requires one local Allow or Reject decision. The Wayland
  desktop also needs the system screen picker. Invited users remain isolated.
- Upgrade the Relay and Agent together. Both controls remain off by default.

## 0.1.0-alpha.22 · 2026-12-13

- Add [Host terminal](docs/host-terminal.md) to the existing CWC account
  website for a pinned, enrolled Linux owner/device pair. Start the user's
  configured interactive shell in their real home, with their project files
  and tools. Requires an explicitly unrestricted local profile, not a share.
- Add experimental current desktop control for a single Linux Wayland screen
  selected locally, with right-click and editing shortcuts. Tested with
  synthetic displays, not on physical KDE.
- Both controls are off by default. Each request requires a fresh account
  password check and local confirmation. Invitations remain isolated.
  The trusted Relay can see traffic. Deployment and device updates are separate.

## 0.1.0-alpha.21 · 2026-12-13

- Add interactive browser terminal input and VT rendering, including Tab,
  arrow keys, Ctrl+C, resizing and full-screen terminal applications.
- On a **trusted private HTTPS Relay only**, the owner can request a Linux
  [project terminal](docs/private-owner-lease.md) with a Landlock profile
  (not All). Project writes require separate permission on both sides.
- Add experimental [single-screen Wayland desktop control](docs/private-owner-desktop.md)
  for Linux owners with a dedicated connection and a system screen picker.
  Verified with synthetic displays only, not a physical KDE session.
- Both private features default to off and require fresh browser and device
  confirmation. The Relay can see the session. Public workbench invitations
  still grant isolated sessions only.

## 0.1.0-alpha.20 · 2026-12-13

- Start or stop the verified managed Agent from one dashboard control.
  The dashboard leaves unrelated processes and unverified services alone.
- Explicitly choosing All on supported Linux workstations now offers the
  isolated terminal and private desktop when available. Per-feature opt-outs
  take precedence. Existing profiles are not upgraded automatically and
  browser access still requires a separate invitation.

## 0.1.0-alpha.19 · 2026-12-13

- Make Remote workbench visible from the account header and My devices when
  enabled. Show which isolated features the Agent offers and how to set up
  offline, unenrolled or older workstations.
- Group workbench invitations by device and offer English and Chinese controls.
  Existing shares still do not grant terminal or desktop access.
- Reorganize device settings, sharing and access removal for desktop and
  mobile. Keep the account forms usable without JavaScript.

## 0.1.0-alpha.18 · 2026-12-13

- Preserve short Unix task output even if the command exits before the PTY
  reader runs. Stop accepting input on exit, and bound the final drain to one
  second when another process holds the terminal open.
- Include the client, installer, Web and workbench changes below. The
  `v0.1.0-alpha.17` tag did not publish release assets.

## 0.1.0-alpha.17 · 2026-12-13 (unpublished candidate)

- Use `cwc` as the short command. Keep `chat-with-cli`, existing service names,
  device identities, configuration paths and release asset names compatible.
- Simplify dashboard setup and reconnect actions. Retry failed Windows setup
  or OAuth without restarting the installer; offer a manual sign-in path.
- Fix Web setup navigation, platform tabs, copy feedback and keyboard handling.
- Add an optional [Web workbench](docs/web-workbench-design.md) for a public
  Relay: a temporary Linux terminal without network or host project mounts,
  and a separate Linux display limited to KWrite and KCalc. Both require
  explicit Relay and workstation opt-in plus a browser-accepted invitation.
  Existing shares grant neither. No development port forwarding is included.
