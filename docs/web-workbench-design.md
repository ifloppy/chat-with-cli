# Web workbench: public Relay pilot

The workbench provides an isolated Linux terminal and a dedicated Linux display for a signed-in device owner or explicitly invited guest. The public Relay and the enrolled workstation each choose their own features. Upgrading a stored profile or sharing a device does not by itself enable either feature. Development port preview and arbitrary port forwarding are not part of this release.

## Operator and device setup

1. Keep the public Relay account origin on HTTPS. Enable `--workbench-terminal` and/or `--workbench-desktop` on the Relay, or the corresponding `workbench_terminal` and `workbench_desktop` booleans in its existing `[relay]` config. The Relay keeps using its existing URL and state. These choices do not enable account registration or modify existing grants.
2. On an enrolled Ed25519/OAuth workstation, start the Agent in `--approval-mode=configured` (the default for `cwc agent`). For just the isolated terminal, use `cwc agent --workbench-terminal`; for just a dedicated display, use `--workbench-desktop`. These switches do not grant ordinary MCP shell or host computer privileges. Do **not** choose All just to use the workbench: it also permits host file writes, shell and desktop control through MCP.
3. Open **Remote workbench** under **My account**. The device owner picks features and a duration (15–60 minutes) for their own account or an accepted device guest. The selected person accepts the separate workbench grant in the browser that will use it. The owner can revoke workbench access without revoking the underlying device invitation.

### Workstation preferences

- On Linux amd64/arm64, entering **A (All)** in `cwc agent setup --interactive` or passing `cwc agent setup --profile all` records `workbench_profile_defaults = true` in the `[agent]` section. On the next configured start, each available feature is offered independently. For a single process use `cwc agent --profile all`. Neither selection starts a browser session.
- Old files with just `profile = "all"` stay unchanged. Pressing Enter to keep existing settings or repairing an identity is not a new selection. Switching to a more restricted profile drops both inherited defaults. The separate shell filtering option and approval modes `ask` and `allow-all` are not workbench consent.
- To disable a feature, use `--workbench-terminal=false` or `--workbench-desktop=false` on setup or startup. Startup flags override the saved booleans `workbench_terminal` and `workbench_desktop`; both override profile defaults. An independent explicit choice persists through profile changes. Delete the corresponding boolean to follow the profile again.
- Missing isolation dependencies skip the affected default with a diagnostic. An explicit startup request still reports an error instead of silently ignoring it. No fallback to a host shell or physical display is permitted.

The terminal needs Linux, bubblewrap, a systemd user manager with cgroup v2 resource controls, and the supported distro's standard shell runtime. It is a temporary scratch workspace with no host or project mounts and no network. The desktop needs Linux, bubblewrap, KWin, Xwayland, dbus-run-session, KWrite, KCalc, xdotool, xrandr and Python Pillow, as well as a systemd user manager. It starts a private display with a limited app and input set. It never uses the physical display, host keyboard or pointer. If the isolation backend is unavailable, the feature fails closed.

## Trust boundaries and lifetime

- Browser sessions are checked against the exact authenticated account and current signed Agent connection. A prior MCP share alone or role alone grants no workbench feature. Replacing an invitation, account browser session or Agent connection does not revive or transfer a workbench session.
- The Agent must independently enable the corresponding provider. Current workbench actions cannot be invoked by the normal MCP endpoint. Each provider has scoped sessions, caps and a short local lease so disconnected processes time out even when no close request arrives.
- Revocation, expiry, logout, device disable, loss of a live connection or emergency stop must deny reattach, output and input. Validate guest process cleanup as well as denial at the browser. Restrict resource use so a trial invitation does not starve the device.
- Terminal content and desktop frames pass through the public Relay. A Relay operator can observe or alter its traffic. Do not enter secrets in the workbench on an operator you do not trust. Record operational metadata only, not terminal input/output or screen contents.

## Local release gates

Run the following on an eligible Linux device in a disposable fixture. They do not connect to production:

```sh
CWC_WORKBENCH_BROWSER_TEST=1 CWC_WORKBENCH_LINUX_TEST=1 CWC_PRIVATE_DISPLAY_TEST=1 \
  go test -p=1 -race -count=1 -timeout=90s ./...
```

- **Browser terminal:** one real isolated PTY, through a real authenticated Agent connection, accepts typed input, returns output, resizes and exits cleanly. Verify an unrelated account and a legacy share cannot open it; verify owner revocation and connection replacement deny reattach and remove session-owned processes.
- **Dedicated display:** a guest can open the approved Linux desktop apps and send basic clicks and keys. Test it while the physical session remains independent, and verify desktop processes exit after the owner revokes the grant. The browser does not support full host desktop parity or forwarding arbitrary input to the host.
- **Defaults and compatibility:** a Relay with no opt-in has no workbench route. Verify `cwc` and legacy commands, installer upgrade and rollback, existing OAuth/device access, and the Web guide before packaging.

Keep the production state separate from test fixtures. Deploy only the reviewed release artifact; retain a rollback and verify health, account/OAuth routes and an Agent reconnect before reporting a production update.
