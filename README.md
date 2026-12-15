# chat-with-cli

Open-source remote development bridge for AI agents.

[简体中文使用指南](docs/README.zh-CN.md) · [English user guide](docs/README.md)

`chat-with-cli` is a Go single-binary MCP server, outbound workstation Agent,
and OAuth-enabled Relay. It provides bounded filesystem access, durable PTY
tasks, checkpoints, privacy-preserving audit metadata, and optional Linux
Computer Use controls.

> Status: early alpha (`v0.1.0-alpha.25`). Linux is the primary host; Termux Android arm64 installation is experimental. See [one-shot Android clipboard setup](docs/android-computer-use.md#one-shot-write-only-clipboard).
> Review [SECURITY.md](SECURITY.md) before exposing a Relay publicly.

Run **`cwc`** in a terminal. On the dashboard, press **Enter** to set
up this workstation, then **Enter** again to sign in and start its background
Agent. If a browser cannot open, `m` starts with manual sign-in instead.
Use the same **Enter** button to stop a verified managed Agent (`y` confirms).
`l` opens logs. Foreground and Termux sessions without a service handle stay
view-only in the dashboard. `o` edits settings and
`q` closes the dashboard without stopping the Agent. The default public
Relay is `https://chat-with-cli.iruanp.com`.

The primary command is `cwc`. Existing `chat-with-cli` commands and service
paths still work. If you have an older install, rerun the installer once to
add the short command without migrating configuration or device identity.

Downstream MCP gateway tools are now advertised on the Relay. Agent-side
connections are opt-in through `~/.config/chat-with-cli/mcp.json`.
See [MCP Gateway & TUI](docs/mcp-gateway.md) for setup, limitations and security,
and [Compatibility and safe upgrades](docs/compatibility-upgrade.md) for mixed
versions, local install previews, and checksum-verified rollback.

The optional [Web workbench](docs/web-workbench-design.md) lets an invited
browser user open a temporary isolated Linux terminal or a dedicated display.
The Relay defaults to off. On supported Linux Agents, explicitly choosing
**All** now offers both features when available; individual switches take
priority. Upgrades and existing MCP shares do not grant browser access.

## Five-minute quick start

Build and test locally:

```bash
git clone https://github.com/ifloppy/chat-with-cli.git
cd chat-with-cli
go test ./...
go build -o cwc ./cmd/chat-with-cli
```

Run a read-only local MCP server. Filesystem reads are limited to the root;
writes, shell execution, screenshots, and input remain disabled:

```bash
./cwc local --root "$HOME/project"
```

For a remote setup, create a Relay configuration on a TLS-terminating host:

```bash
./cwc relay setup \
  --config /etc/chat-with-cli/config.toml \
  --state-dir /var/lib/chat-with-cli \
  --public-url https://cli.example.com \
  --instance-mode private
./cwc relay --config /etc/chat-with-cli/config.toml
```

Read the one-time setup token from the local file path printed by `relay
setup`, open `https://cli.example.com/setup`, and create the owner account.
The setup page is disabled after the first administrator is created.

On the workstation, run the launch command printed by the verified installer.
The dashboard starts a background Agent using the configured permissions.
For a foreground connection instead, run `cwc connect`. It can
refresh an OAuth session or ask for browser approval and lets you choose
interactive local approvals, allow all capabilities for this process only, or
stay with the configured profile. Missing or remotely expired OAuth credentials
are re-authorized automatically; a genuinely missing local device identity is
replaced with a new immutable identity before OAuth continues. Headless/SSH
workstations are supported too: when no Linux graphical session is available,
OAuth displays its one-time authorization URL on the controlling TTY and asks
you to paste the final localhost callback URL after authorizing in any browser.
Use `--manual-oauth` to force this flow:

```bash
curl -fsSL https://raw.githubusercontent.com/ifloppy/chat-with-cli/main/install.sh | sh
cwc agent setup \
  --relay https://cli.example.com \
  --root "$HOME/project" \
  --device workstation \
  --profile read-only \
  --install-systemd
cwc connect
# Review config/unit before starting anything.
systemctl --user daemon-reload
systemctl --user enable --now chat-with-cli-agent.service
```

Use `https://cli.example.com/mcp` as the recommended remote MCP endpoint. One
OAuth grant can then see only the devices owned by that account, list them with
`devices_list`, and route each tool call using a durable short selector (e.g. `d/1`), a personal alias, or an immutable ID. Omit `device` only if exactly one enabled accessible device exists. Immutable
`/mcp/id/<immutable-device-id>` endpoints remain available when a client should
be pinned to exactly one workstation. In ChatGPT or another MCP client, choose
OAuth authentication and refresh the tool list after authorization. For a developer workstation,
explicitly choose `--profile read-write` (legacy alias: `developer`) or enable individual capabilities; see
[Agent configuration](docs/agent.md).

## Security defaults

| Capability | Default | Explicit opt-in |
| --- | --- | --- |
| Filesystem read | only inside `--root` | add a narrowly scoped root |
| Filesystem/checkpoint write | off | `--allow-file-write` |
| Arbitrary shell / PTY | off | `--allow-exec` |
| Exec filesystem boundary | none for read-only; coding profiles select Landlock on Linux | `landlock`, `protected`, or `none` |
| Screen read (screenshots) | off | `--allow-screen` |
| Accessibility read (AT-SPI) | off | `--allow-accessibility` |
| Keyboard, pointer, semantic UI writes | off | `--allow-computer-use` |

The default profile is read-only. `--root` is a filesystem-tool boundary, not
a sandbox for shell commands. Landlock restricts filesystem access only; it
does not remove the Agent user's network, process, or inherited-secret access.
The interactive workstation settings always leave the final choice to the
operator: `[L]` keeps the Landlock workspace boundary, `[P]` keeps normal user
filesystem access while masking Chat with CLI private paths with bubblewrap, and
`[F]` runs with no shell filesystem filtering. If a broad root overlaps private
state, `[P]` is the recommended broad-HOME choice; the operator can still choose
Full user access or a narrower Landlock root. Repeat `--protected-path PATH` to
mask additional operator-selected files/directories in `[P]` mode and filesystem tools.
Best-effort returned-text redaction is also available with repeatable
`--redact-line-term TERM`. It is disabled by default and is not a security
boundary; use protected paths for actual secrets.

Private Relay mode is the default. Public users manage their own devices,
browser sessions, password, and OAuth token families from `/account`; instance
operators manage registration/invites, DCR, MCP/Agent access, all users/devices,
and the emergency kill switch from `/admin`. Emergency disable operations contract authority immediately;
re-enabling devices/users or releasing the global kill switch requires recent
administrator re-authentication. OAuth uses PKCE S256, exact user/resource/scope
and device-owner binding, rotating refresh-token families, bounded sessions,
and one-way server-side token identifiers. Public traffic must use HTTPS behind
a carefully configured reverse proxy. A Relay that cannot durably persist
authorization state fails closed and reports HTTP 503 from `/health`.

**A public Relay is not an end-to-end privacy boundary.** Public mode isolates
ordinary users from each other, but the Relay operator controls the server
software and can modify it to observe or alter MCP requests and results. Do not
trust any public instance—including one operated by the software author—with
secrets or high-trust computer access. Self-host a private Relay when that
operator trust is unacceptable.

## Architecture

```text
MCP client / ChatGPT --HTTPS + OAuth--> Relay --outbound WebSocket--> Agent
                                             \
                                              `-- bounded Engine tools
```

The Relay cannot initiate a connection to the workstation. The Agent connects
outbound and reconnects automatically. A direct `local` stdio mode and a
loopback `serve` HTTP mode are available when no Relay is needed.

## Common commands

```text
cwc relay setup       create config and one-time setup token
cwc relay install     review or apply a checksum-verified binary install
cwc agent setup       create config and optional inactive user unit
cwc doctor            inspect local and Relay prerequisites
cwc status            show local config and user-unit state
cwc update            verified atomic update (Android applies by default)
cwc rollback          review or restore the verified local previous binary
```

`agent setup --install-systemd` writes a hardened user unit but never enables
or starts it. Review the generated unit and activate it manually only when the
security audit and first browser login are complete.

## Documentation

- [Quick start](docs/quick-start.md)
- [Private Relay](docs/private-instance.md) · [Public Relay](docs/public-instance.md)
- [Agent configuration](docs/agent.md) · [Computer Use](docs/computer-use.md)
- [ChatGPT/MCP compatibility](docs/chatgpt.md)
- [Security](docs/security.md) · [Threat model](docs/threat-model.md)
- [Reverse proxy](docs/reverse-proxy.md) · [Cloudflare](docs/cloudflare.md)
- [User account](docs/account.md) · [Administration](docs/admin.md)
- [Install](docs/install.md) · [Upgrade](docs/upgrade.md) · [Backup/restore](docs/backup-restore.md)
- [Self-host with ChatGPT](docs/self-host-with-chatgpt.md)
- [Troubleshooting](docs/troubleshooting.md)

A device-pinned MCP endpoint advertises native tools plus the Gateway and
management tools supported by the connected Agent. The account-level `/mcp`
endpoint adds read-only `devices_list` and conditionally advertises Gateway
tools. Use a selector returned by that list when choosing a workstation.
Read-only/destructive/open-world annotations and human-readable titles are explicit. The raw Streamable HTTP
`initialize` and `tools/list` path is covered by a regression test; a client's
tool cache or policy may still hide tools after a server-side change.

## Computer Use

Computer Use is opt-in and Linux-first. Accessibility inspection uses AT-SPI2;
KWin ScreenShot2, Spectacle, `grim`, and GNOME Screenshot are supported where
available; Wayland input prefers the XDG RemoteDesktop Portal. The Agent does
not automatically use `/dev/uinput` or another consent-bypassing input path.
Portal persistence defaults to the Agent process lifetime. See
[Computer Use](docs/computer-use.md) and [Security](SECURITY.md).

## Known limitations

- The Relay state remains a single-process JSON store, locked and atomically replaced with fsync. Production startup now takes an exclusive process-lifetime lease, so a stale second Relay cannot run against the same state directory.
- Headless credential fallback stores raw OAuth access/refresh tokens in a
  0600 file. Account passwords are never stored there. Native Secret Service,
  KWallet, Keychain, and Credential Manager integrations remain future work.
- Landlock is Linux-only and filesystem-only. It is defense in depth, not a
  complete container or network sandbox.
- Legacy name routes remain for alpha compatibility. Agents should use immutable
  `/agent/id/<id>` routes. MCP clients should normally use account-level `/mcp`;
  immutable `/mcp/id/<id>` remains available for intentionally device-pinned grants.

## License

GPLv3. See [LICENSE](LICENSE). Version/build conventions are documented in
[docs/release.md](docs/release.md). See the [changelog](CHANGELOG.md) for release notes.

### Windows workstation

Download the Windows AMD64 package, extract it, then double-click `install-windows.cmd`. See [Windows Agent installation](docs/windows-agent.md) for PowerShell options and unattended startup.
