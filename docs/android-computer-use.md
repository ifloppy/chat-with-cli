# Android Computer Use in Termux

Use the native Android arm64 CWC binary in your existing Termux installation. The
Termux agent connects to the existing Relay, and the account MCP endpoint routes
calls to the selected device. For account MCP calls, pass the `device` selector
from `devices_list`. Upgrade the agent and Relay to builds containing these
tools. Older releases can still use their existing MCP tools and protocol.

## Start in Termux

Use your existing CWC device setup and run `connect` as the Termux user.
For a screenshot-only computer session on a KernelSU device, grant Termux the
usual local KernelSU authorization for `su`, then run:

```sh
CWC_ANDROID_BACKEND=root cwc connect --manual-oauth \
  --approval-mode=configured --profile=custom --allow-screen \
  --allow-accessibility=false --allow-computer-use=false \
  --allow-exec=false --allow-file-write=false
```

Add `--allow-computer-use=true` for input. Set `--allow-accessibility=true`
independently for UI dump and foreground inspection. Selector-based UI invoke
requires both accessibility and input. The existing filesystem roots still
govern file reads, including `fs_read_image`. Screen and accessibility grants
apply to the Android display rather than to files under those roots.
The desktop capability profiles and the existing temporary approval modes
continue to bundle permissions. Use configured approval mode and the custom
profile to select individual Android permissions.

Backend settings are environment variables inherited by the agent at launch:

| `CWC_ANDROID_BACKEND` | Behavior |
| --- | --- |
| `auto` (default) | Try an authorized `su -c` UID probe. Fall back to ADB only if an explicit serial was configured and the probe fails. |
| `root` | Use authorized `su -c` for individual Android system commands. Keep the agent itself under the Termux UID. |
| `adb` | Use `adb -H 127.0.0.1 -P 5037 -s SERIAL shell -T` with the required serial in `CWC_ANDROID_ADB_SERIAL`. |

Use an already-running loopback ADB server on port 5037 with the same ADB
version as the client. CWC uses the numeric host so a missing server yields an
error. [ADB client source](https://android.googlesource.com/platform/packages/modules/adb/+/refs/heads/main/client/adb_client.cpp)

Install the ADB client separately if using ADB, and use Android's documented
debugging authorization or wireless pairing to establish the connection.
For example, after establishing the connection:

```sh
CWC_ANDROID_BACKEND=adb CWC_ANDROID_ADB_SERIAL='192.0.2.10:5555' \
  cwc connect --manual-oauth --approval-mode=configured \
  --profile=custom --allow-screen
```

Use the serial reported by `adb devices` for the intended device. ADB operates
on that selected Android device. The agent uses the authorized transport as
configured and does not change pairing, authorization, or debugging settings.
The root backend invokes individual commands and never starts a privileged
background agent.

Stop the foreground agent with Ctrl-C. To change settings, restart it with
the desired flags and environment. Existing Termux lifecycle and updater
commands still apply. Android may suspend or terminate Termux in the background,
and screen capture depends on the device display and lock state.

## Clipboard using Termux:API

Since v0.1.0-alpha.26, the Termux backend runs the official `termux-clipboard-set`
command directly through stdin. It replaces the existing system clipboard
once per call without requiring the CWC companion APK, a pairing code, or a
local tap on every write. It never calls `termux-clipboard-get`, presses Paste,
or submits a form. Upstream [Termux:API's clipboard handler](https://github.com/termux/termux-api/blob/master/app/src/main/java/com/termux/api/apis/ClipboardAPI.java#L17-L38)
internally attempts to read the old clipboard before choosing the write branch
but does not return the old content on that branch. Use the CWC companion
below if you prefer a write-only Android implementation.

1. Use the standard `com.termux` app with the official [Termux:API add-on](https://github.com/termux/termux-api)
   signed by the same source as your installed Termux. In Termux, install the
   matching CLI package with `pkg install termux-api` if it is missing. The
   presence of `termux-clipboard-set` alone does not confirm the backend can
   write. Termux distribution variants may bundle a different set of APIs.
2. Run `cwc agent clipboard termux-enable` in the phone's terminal (with the
   same `--config` or `--state-dir` option before the action if customized).
   Reconnect the owner-enrolled Agent with its existing computer-control
   permission, and refresh the MCP tools. This opt-in persists until disabled
   and does not grant clipboard access to delegated shares.
3. Call `computer_clipboard_set` on your own selected device. Unicode,
   including Chinese, emoji and line breaks, goes through stdin, not
   command-line arguments. Leading/trailing whitespace is preserved, but
   blank or invalid UTF-8/NUL input and payloads over 64 KiB are rejected.
   The add-on can be affected by Android background and clipboard policy;
   verify with a harmless sample and manual paste. If the call fails or
   times out, check the device first. CWC does not retry or fall back.
4. To revoke clipboard writes on the device, run
   `cwc agent clipboard disable`. Reconnect to hide the tool from its
   advertised capabilities. To select the distinct APK path, run
   `cwc agent clipboard pair` and follow the steps below.

## One-shot write-only clipboard

Experimental Android 8+ companion for paired Termux devices. This is separate
from ASCII keyboard input. Install only the signed `cwc-clipboard-android.apk`
published with the CWC release, comparing its companion SHA-256 file and
signing-certificate fingerprint before first use. The SHA-256 signing
certificate fingerprint for `org.chatwithcli.clipboard` is
`f46da02ad706c349e73f6d5aaa28d7359a33fb5ce55992ce507394b03a7be89e`.
Check it with `apksigner verify --print-certs cwc-clipboard-android.apk`.
Both the Relay and native
Android arm64 Agent need alpha.25 or newer. This alternative uses no
root/ADB clipboard calls and does not ask for Accessibility permissions.

1. Pause the old Agent. On the phone, run `cwc agent clipboard pair` in Termux.
   Use the same `--config` or `--state-dir` before `pair` if you customized it.
   In **CWC 剪贴板**, tap **显示／隐藏配对码**, select and copy the code locally,
   paste into the hidden Termux prompt, then press Enter. Do not send this
   code to a chat, include it in a command, or capture it in a log. The code
   is a certificate pin and random secret stored in private Agent state.
   Clear the code from system and keyboard clipboard history after pairing.
2. Reconnect the enrolled OAuth Agent with its existing computer-control
   permission. The device owner must invoke the tool on the trusted Relay;
   sharing even a full tool profile does not grant this RPC. A user with
   independent shell access can still access that user's files: keep the
   Agent and phone trusted. Refresh MCP tools after the upgrade.
3. Tap **接收一次** and wait for ready status. Switch back to the intended app.
   For up to 90 seconds the companion listens on 127.0.0.1:38143 using
   pinned TLS. Example account MCP call (use your own selector):
   `computer_clipboard_set({"device":"d/1","text":"示例 🌟"})`.
   It replaces existing clipboard text once (non-empty Unicode, up to 65,536
   UTF-8 bytes, no NUL). The tool does not read the previous or new clipboard,
   paste, type, or submit. Do not transfer secrets: the calling client, trusted
   Relay, system clipboard and input method can see clipboard-bound text.
4. Manually paste in the intended field to verify. Success means the
   platform call returned, not that vendor policy permitted the write. If
   the connection drops, check the device before retrying. No auto-retry.
5. Tap **取消接收** to cancel, or **解除配对** to rotate the secret and stop
   reception. Run `cwc agent clipboard unpair` locally and reconnect to
   remove the Agent copy and update advertised capabilities.

## CPU wake lock and battery settings

The native Android Agent requests Termux's CPU wake lock at startup using
`termux-wake-lock`. This applies to both the TUI and direct `connect` or
`agent` commands. It does not keep the display on. An unavailable or failed
helper is logged without preventing the connection.

Use `--android-wake-lock=false` or set `android_wake_lock = false` in the
existing `[agent]` TOML section to disable the request. The Termux lock is
shared across sessions; the Agent leaves it unchanged on exit by default.
If no other session uses the lock, release it in Termux with
`termux-wake-unlock`. To explicitly allow the Agent to release it on a normal
exit, pass `--android-wake-unlock-on-stop` or set
`android_wake_unlock_on_stop = true` under `[agent]`.

A wake lock increases battery consumption and does not guarantee network
access during Doze or prevent Android from terminating the app. For long
sessions, review Termux's battery optimization and background activity
settings in Android. The Agent does not modify global power settings.

## Tools and coordinates

- `computer_info` reports the selected backend mode and permission flags.
- `computer_screenshot` returns typed MCP image content. Choose `png` or `jpeg`
  and optional `jpeg_quality`. Android accepts a `crop` rectangle in raw
  pixels and `resize_width` and/or `resize_height`. Providing both fits the
  image in that box with its aspect ratio preserved. Use `stretch=true` for
  exact dimensions. Input and output are capped at 20 MiB and 20 million
  pixels per image. Encoded bytes travel inside the existing agent RPC and
  appear as MCP image content at the endpoint.
- `computer_observe` defaults to visual observation on Android and defaults
  to JPEG. Use `include_ui=true` and/or `foreground=true` to request optional
  Android data. `screenshot=never` selects a UI-only call. Unsupported or
  failed UI dumps are reported in `ui_error` alongside the captured image.
- `computer_touch` performs a tap by default, a long press with
  `duration_ms`, or a swipe with `end` and `duration_ms`. Use 1–5000 ms for
  a press or swipe. `screen` is the default space and uses current display
  pixels. `image` uses output-image pixels. `normalized` spans 0–1 within the
  returned image, including the crop. The latter two require the current
  screenshot's `frame_id` (from `frame.id`). Swipe endpoints inherit space
  and frame ID when omitted.
- Frame metadata records the raw size, crop, default display ID and
  rotation in degrees when verified. Output width and height accompany the
  frame. Only the latest frame is retained, for up to 30 seconds. Coordinate
  input requires current display geometry. Frame-bound input also checks
  the backend, display size, and rotation. Recapture after a rotation or
  geometry change. A frame cannot guarantee that an app's content stayed
  the same between calls.
- `computer_move` sets a virtual position with integer coordinates.
  `computer_click` taps that position with the left button, and
  `computer_scroll` simulates a bounded swipe. A new screenshot clears the
  virtual position. Prefer a single `computer_touch` call for a direct gesture.
- `computer_key` accepts one allowlisted key, such as HOME, BACK, ENTER,
  BACKSPACE or a direction. `computer_type` uses Android input for printable
  ASCII, up to 1024 characters. Spaces are supported. Unicode, control
  characters, per-key delay, and the literal sequence `%s` are unsupported.
- `computer_launch` opens a launcher activity using a validated package name.
- `computer_ui_tree` and `computer_ui_find` use a bounded stock
  `uiautomator dump`. Password subtrees are omitted. `computer_ui_invoke`
  uses a fresh unique clickable match, checks the foreground package and
  geometry, and taps the element center. Stable semantic references, UI text
  editing, and native accessibility actions are unavailable on Android.
- `computer_actions` runs up to eight ordered steps within 25 seconds. Each
  step contains one of `touch`, `key`, `type`, or `launch`. The result reports
  how many completed and the first error. Other requests can run between steps.
  Updated Relays forward batch cancellation to updated agents. Cancellation
  can stop pending steps and cannot undo input already delivered to Android.
- `fs_read_image` reads PNG or JPEG inside the existing file roots, subject to
  protected-path, link, byte, and pixel checks. It returns an MCP image with
  MIME type and dimensions as structured metadata. Filesystem permissions
  govern it independently of computer permissions.

## Optional visual adapter compatibility

By default, the image tools return standard MCP `ImageContent` alongside
structured metadata. Some clients discard native content blocks when
structured content is present. For a programmatic client that can construct
visual inputs, opt in with `image_delivery="bridge"` on
`computer_screenshot`, `computer_observe`, or `fs_read_image`. The MCP
endpoint returns a bounded `image` object (`type`, `mimeType`, `data`)
in structured output (under `screenshot.image` for observe). Decode its
Base64 bytes in the client or pass the corresponding data URI to the
client's visual-input adapter. Do not send encoded bytes into model text,
persist them in logs, or expose screenshots at public URLs.

This option is processed at the MCP server/Relay, not the Agent. It preserves
the same Agent's capture and frame identifiers, requires the existing
permissions, and does not change default behavior or add a new listener.
Bridge images are limited to 512 KiB of encoded PNG/JPEG bytes before
Base64 expansion; use JPEG, lower quality, or Android resize/crop for
larger images. Native delivery retains its original limits. A client with
no visual adapter still cannot be guaranteed to see images.

## Limits and verification

CWC uses the stock screen capture command with Android's secure-window
behavior. The current implementation targets the primary display and does not
provide continuous video, multitouch, or an accessibility service.
OEM differences in `dumpsys input` can leave rotation or dimensions unverified.
Capture can still succeed, while coordinate input will fail closed. The parser
uses the format from the [AOSP input viewport dump](https://android.googlesource.com/platform/frameworks/native/+/master/include/input/DisplayViewport.h). Some devices
and games expose little semantic data, and some Android builds may prevent
`uiautomator` from writing its dump to stdout. Use visual observation in these cases.

For contributor verification, use `go test ./...` and
`go build ./cmd/chat-with-cli`. The Android release workflow cross-builds
with the Android NDK and CGO. Automated tests use a simulated Android runner
for capture, geometry, input, permissions, and UI parsing. The loopback Relay
test uses a fixture agent and checks typed MCP image content and metadata.
On hardware, verify screenshot delivery through account MCP, screen and image
taps, rotation invalidation, and UI dump independently. PKG110 ColorOS 16
capture, coordinate mapping, foreground inspection, and ADB transport still
need end-to-end validation with the native build.
