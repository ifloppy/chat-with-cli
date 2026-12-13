# Windows workstation Agent (initial support)

The Windows AMD64 console executable uses pipe-backed tasks and Windows Job
Objects rather than Unix PTYs. It can run non-interactive CLIs and downstream
stdio/HTTP MCP tools in the signed-in user's session. Full ConPTY and semantic Windows UI Automation are not yet implemented. Native
Windows screen capture and pointer/keyboard control use Win32 APIs without external
programs. See the computer-use section below. Windows task
stop signals all translate to termination. Native smoke tests are included in CI;
cross-compilation alone does not verify real hardware or browser login behavior.

## One-click installation

Unzip the Windows AMD64 release package and double-click
`install-windows.cmd`. Review the device, Relay and permission summary, then
complete the one-time browser OAuth approval. The installer copies the binary
into the current user's local application directory, preserves existing
configuration and identity, and registers/starts a per-user logon task.
Open a new PowerShell or Command Prompt window and type `cwc`. The small
`cwc.cmd` launcher forwards arguments and exit status to the existing
`chat-with-cli.exe` next to it, including after updates and rollbacks. This
keeps existing tasks working without requiring administrator privileges.

PowerShell alternatives (from the extracted directory):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\install-windows.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\install-windows.ps1 -Relay https://YOUR-RELAY -Device studio-windows -Workspace D:\Research
powershell -NoProfile -ExecutionPolicy Bypass -File .\install-windows.ps1 -ApprovalMode allow-all
```

The latter grants all supported operations to authenticated remote callers as
the signed-in user and should be used only for explicitly trusted devices.
The default is the configured read-write profile for new devices.
Use `-Foreground` for interactive approvals, `-NoStart` for installation
without registering/starting a task, `-ManualOAuth` for manual callback entry,
and `-LoginAgain` to renew OAuth. The installer adds its executable directory to
the per-user PATH. The first prompt comes **before** downloading or stopping
the old Agent: Enter installs/resumes, M selects manual sign-in, E explicitly
edits existing settings, and N cancels without changes.

If setup fails, retry with R or correct settings with E without downloading
again. If browser sign-in fails, choose M for manual callback or B to try the
browser again. Enter at a failure prompt exits; rerun the installer to resume
saved configuration. `-Yes` does not prompt for retries. Run
`powershell -NoProfile -File .\scripts\test-install-windows.ps1` from a source
checkout for offline tests of these prompts without installing anything.
When an executable is not bundled, the script downloads a release containing
Windows assets and verifies it against its SHA256SUMS. Use `-Binary` for a
trusted local build, or `-Version` for a specific published tag.

For upgrades, launch the installer independently of the running Agent (for example locally or from a separately registered interactive scheduled task), not as an Agent child task. Stop a foreground Agent explicitly before replacing it. Existing scheduled task arguments are preserved unless an approval mode is explicitly supplied; the previous executable is retained for rollback. A running task alone does not establish Relay connectivity.

The TUI background start uses Windows Task Scheduler, not systemd; it reuses an existing matching task or registers an on-demand task. The installer-created scheduled task starts at user logon, restarts on failure, and does not
require SYSTEM privileges. It does not enable automatic Windows sign-in or
power on a shut-down machine. Check the device's online status after setup.

## Manual installation and developer build

Build from Linux:
```sh
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o cwc.exe ./cmd/chat-with-cli
```

On Windows, place the executable in a stable directory and use PowerShell:
```powershell
.\cwc.exe agent setup --relay https://YOUR-RELAY --device studio-windows --root "$env:USERPROFILE" --profile read-write --exec-sandbox=none
.\cwc.exe connect --approval-mode=ask
```
Authenticate in the browser and verify the correct device. Configure the browser
MCP from the same Windows user. For unattended use, after reviewing the
permissions, stop the foreground process and run:
```powershell
.\scripts\install-windows-agent-task.ps1 -Executable .\cwc.exe -ApprovalMode configured -WhatIf
.\scripts\install-windows-agent-task.ps1 -Executable .\cwc.exe -ApprovalMode configured
Start-ScheduledTask -TaskName 'Chat-With-CLI Agent'
```
The task runs at user logon and restarts on failures. It does not enable
auto-logon, run as SYSTEM, or turn on a powered-off machine. For the studio,
keep the existing Sunlogin remote desktop as a separate recovery path.
Use a dedicated standard Windows account and browser profile for client data.
Protect Relay credentials, restrict the browser MCP to localhost, and avoid
exposing arbitrary tools to untrusted clients.

## Native computer use

The Agent must run in the signed-in user's **unlocked interactive desktop**.
With the respective screen/control permissions enabled, `computer_screenshot`
captures the virtual desktop using GDI; `computer_move`, `computer_click`,
`computer_scroll`, `computer_key` and `computer_type` use Win32 input APIs.
The image includes all monitors; coordinates are physical pixels relative to
the virtual screenshot's top-left corner, including monitors to the left of the
primary display. PNG and JPEG are supported. Android-specific crop/resize and
frame IDs are not supported here. Unicode typing does not modify the clipboard.
Windows integrity-level restrictions (UIPI), secure desktops, lock screens and
noninteractive services are not bypassed.

`computer_info` separates permissions (`*_allowed`) from detected
backends (`*_available` and backend names), and returns a desktop error
when unavailable. Semantic UI tools return an explicit unsupported-platform
error, not a Linux D-Bus error; `computer_observe` can still return a screenshot
with `ui_error` when semantic inspection is unavailable. Use a configured browser
MCP for semantic browser operations until UI Automation support lands.

## Hosted Windows onboarding

The Relay Connect page can offer a one-line PowerShell installer and direct
ZIP download when the operator provisions a trusted Windows AMD64 release
package at `<state-dir>/downloads/chat-with-cli-windows-amd64.zip`. Only this
fixed artifact is served, never the state directory itself. Include the
Windows executable, install-windows.ps1, install-windows.cmd and SHA256SUMS.
The installer verifies the executable against the bundled manifest. The
Connect page uses foreground interactive authorization; for unattended
startup, omit -Foreground. Self-hosted HTTPS Relays without a hosted package
show manual release installation instructions instead.
