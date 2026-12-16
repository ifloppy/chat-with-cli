# Agent configuration

The default config path is `~/.config/chat-with-cli/config.toml` (or
`$XDG_CONFIG_HOME/chat-with-cli/config.toml`). Create it with:

```bash
cwc agent setup --relay https://cli.example.com --root "$HOME/project" --device workstation
```

CLI flags override config values. Secrets belong in environment variables or
the 0600 credential store, not TOML. The generated file contains no account
password.

For temporary connection troubleshooting, use the built-in `--debug` flag
with `connect` or `agent` (including Termux/Android):

```sh
cwc connect --debug --manual-oauth --approval-mode=configured \
  --profile=read-only --root="$HOME/projects"
```

Debug output is disabled by default. When enabled, it logs only the connection
stage, HTTP status, and sanitized error classification, rate-limited for repeated
errors. It does not log token values, OAuth callback URLs, device proof headers,
or HTTP response bodies. `--debug` never expands remote capabilities.

## Profiles

| Profile | Enabled capabilities |
| --- | --- |
| `read-only` (`R`) | filesystem reads under roots |
| `read-write` (`W`) | read, filesystem/checkpoint write, PTY shell |
| `desktop-computer-use` (`D`) | screen/accessibility read and computer input/write |
| `all` (`A`) | read-write plus all desktop/computer-use capabilities |
| `custom` (`C`) | individual flags only |

Capabilities can also be selected separately:

```text
--root PATH                 repeat for allowed filesystem trees
--allow-file-write          filesystem and checkpoint writes
--allow-exec                arbitrary PTY shell commands
--exec-sandbox=landlock     restrict shell filesystem access to workspace roots
--exec-sandbox=protected    keep normal user filesystem access but mask Chat with CLI private paths (Linux + bubblewrap)
--protected-path PATH       additionally hide this file/directory from filesystem tools and protected shell mode; repeatable
--redact-line-term TERM      best-effort case-insensitive output redaction; repeatable, disabled by default
--allow-screen              screenshots
--allow-accessibility       desktop or Android semantic inspection
--allow-computer-use        keyboard, pointer, semantic UI writes
--kill-switch-file PATH     deny every Engine call while the file exists
--max-active-tasks N        bounded concurrent PTY tasks (maximum 256)
```

For Termux backend setup and Android-specific permission behavior, see
[Android Computer Use in Termux](android-computer-use.md).

`agent setup` prints every configured filesystem root and warns when `/` or the
whole home directory is exposed. Coding profiles use a project-like root by
default. Interactive settings expose the shell boundary explicitly: `[L]` uses
Landlock, `[P]` uses bubblewrap to preserve the normal user filesystem while
masking Chat with CLI private paths, and `[F]` uses Full user access
(`--exec-sandbox=none`). A broad HOME root cannot be represented as “allow parent
but deny a child” by Landlock, so the interactive CLI recommends `[P]` for that
case instead of rejecting the operator's desired root. Non-interactive setup
still rejects an internally inconsistent Landlock combination; use
`--exec-sandbox=protected` or `--exec-sandbox=none` explicitly. Read-only still means
every readable file under the root can be returned to an authorized MCP client.
A root is not a shell sandbox. Protected mode intentionally keeps the Agent
user's normal filesystem authority and real HOME, but masks the configured
private Chat with CLI paths inside a private mount/PID namespace. Additional
operator-selected paths can be saved in `agent.protected_paths` or supplied with
repeatable `--protected-path PATH`. Full mode has no shell filesystem filtering.
Neither mode removes network/process authority.

`--redact-line-term TERM` optionally replaces returned text lines containing a
matching term with `[REDACTED LINE]`. Matching is case-insensitive and no terms
are enabled by default. The filter applies to file reads/search results,
checkpoints, task output, and returned task command/name metadata; it does not
modify source files, task logs, or executed commands. This is best-effort output
filtering, not a security boundary: encoding, transformation, or chunk splitting
can evade term matching. Put real secrets behind `--protected-path` instead.

## Coding file workflow

For an existing source file, call `fs_read` first and pass its returned
`sha256` to `fs_patch` or `fs_write` rewrite. `fs_patch` requires the exact
match count and rejects stale snapshots; it is the preferred operation for a
localized edit. Use `fs_mkdir`, `fs_move`, and `fs_delete` for lifecycle changes.
Deleting an existing file also requires its snapshot, moving a file requires a
source snapshot, and replacing an existing move destination requires a second
destination snapshot. Existing append requires a snapshot unless the explicit
`unsafe_allow_unchecked_append` log-style escape hatch is requested. Then use
`task_start`/`task_wait` for formatters, tests, builds, and `git diff`/`git
status`.

## OAuth and device identity

`login` explicitly performs a fresh browser OAuth authorization with PKCE S256;
`logout` revokes the current workstation token family at the Relay and removes
only that exact local device credential. The local fallback store is
`~/.config/chat-with-cli/credentials.json`, mode 0600 under a 0700 directory.
It contains raw access/refresh tokens for unattended reconnects, but never the
Relay account password. Deleting it removes local credentials; the Relay admin
must revoke the server-side client or token family for immediate invalidation.
Refresh and atomic replacement are serialized across Agent processes with an
advisory lock. Remote Relay origins must use HTTPS/WSS (loopback HTTP is
allowed for local development), and active Agent WebSockets revalidate their
credential before every brokered RPC.

`agent setup` also creates a 0600 Ed25519 identity file and stores its path in
the config. The immutable device ID is derived from that public key rather than
chosen independently. For normal foreground use, run `cwc connect`; it
refreshes credentials and automatically opens browser OAuth when credentials are
missing, expired, or rejected by the Relay. If the Relay reports HTTP 410 because
the device identity was permanently revoked, interactive `connect` preserves the
retired key, generates a fresh Ed25519 identity and immutable ID, updates the
config, and starts OAuth for the replacement identity. Explicit `cwc
login` remains available when re-authorization is desired even while the current
credential is still valid.

Headless workstations are supported without changing the Relay protocol. On
Linux, if neither `DISPLAY` nor `WAYLAND_DISPLAY` is available, OAuth
automatically switches to manual mode. You can also force it with
`cwc connect --manual-oauth` or `cwc login --manual-oauth`
(or `CHAT_WITH_CLI_MANUAL_OAUTH=1`). The CLI shows the one-time authorization
URL only on the controlling TTY. Open it in a browser on any device, complete
authorization, then copy the complete final `http://127.0.0.1:<port>/callback`
URL from that browser back into the CLI. A failed localhost page on the browser
device is expected. The pasted callback is accepted only when its loopback
host, port, path, OAuth state, and single authorization code exactly match the
current PKCE flow.

Before DCR, the CLI obtains a short-lived one-time registration challenge from
the Relay, signs it with the device private key, and submits that proof with
the DCR request. Device-bound Agent DCR accepts only loopback HTTP callbacks;
external HTTPS callbacks remain available to ordinary MCP clients, not Agents.
Every later WebSocket connection uses a separate one-time
Relay challenge bound to the Agent resource and current bearer fingerprint.
The Relay binds the verified public key to the device. A stolen Agent OAuth
bearer or captured old proof alone is insufficient to impersonate a PoP-bound
device.

Immutable IDs are normalized to one lowercase canonical form across OAuth,
Relay routes, Agent WebSockets, and the credential store. Protect both the
identity private key and credential file. `cwc status` and `doctor`
check identity-file permissions and ID/key consistency without printing key
material.

If the configured identity file is genuinely missing, `connect` and `login`
treat the old immutable ID as unrecoverable locally: they generate a fresh
0600 identity, update the config to its new ID, discard only the obsolete
device credential, and continue with browser OAuth. Corrupt, insecure, or
mismatched identity files are not auto-replaced and still fail closed.

Legacy alpha Agents that have no Ed25519 identity are rejected by a current
Relay by default. For a controlled migration only, a Relay operator may enable
`relay.allow_legacy_unbound_agents = true` (or
`--allow-legacy-unbound-agents`). While enabled, the admin page shows a critical
warning because possession of an old Agent bearer is sufficient to impersonate
an unbound device. Create a new identity with `agent setup`, authorize and verify
the new immutable ID, permanently revoke the old route, then disable migration
mode. Do not reuse the retired ID.

When the authenticated Relay session is revoked or disconnected, the Agent
ends that remote session: in-flight calls are canceled, detached PTY tasks are
terminated, and the active Desktop Portal control session is closed. This is a
security-first default; do not rely on remote PTY tasks surviving disconnects.

## MCP tool audit output

Foreground `agent` and `connect` sessions print the complete 38-tool MCP
inventory when they start. Each entry includes its read-only/mutating and
open-world classification, plus the local capability summary. Every inbound
MCP call is then printed by tool name before authorization and execution. This
line is still emitted in `--approval-mode=allow-all`; the mode changes
authorization, not audit visibility. Arguments, file contents, commands,
screenshots, and results are intentionally omitted from this display.

## systemd user unit

`agent setup --install-systemd` writes a unit with `NoNewPrivileges`,
`PrivateTmp`, `ProtectSystem=strict`, `ProtectHome=read-only`, and related
hardening. It remains inactive and disabled. First complete OAuth, inspect the
unit and paths, then decide whether to enable it manually. Do not run the Agent
as root or with `sudo`; graphical session permissions usually belong to the
logged-in user.

## Execution boundary update

New setups default to the OS account's normal execution permissions
(`exec_sandbox = "none"`). `--approval-mode=allow-all` explicitly skips the
legacy OS shell sandbox for that process; it does not change authentication,
file tool path checks or OS administrator rights. Existing explicit Landlock
and protected configurations remain supported temporarily, and configured
starts continue honoring them. The interactive connect prompt defaults to ask.


## Browser device tools

Visit **My devices → Device tools** on the Relay. The page is available only
to the owner of a signed, enrolled device; shared devices and legacy Agents
do not inherit access. A compatible Linux or Termux Agent can sample CPU and
memory without shell access. Some devices, notably Android versions with
restricted kernel counters, may report one or both values as unavailable.

Remote folder browsing is **off by default**. On a compatible device, use
`cwc agent --allow-browser-files` with your existing options, or set
`allow_browser_files = true` in the local `[agent]` configuration and restart
the Agent. Browser device tools are unavailable in interactive ask mode. Use narrow, explicit `--root` directories; no new filesystem
roots are granted. The browser only lists visible names, up to 200 entries
per directory. It does not expose file contents, hidden paths or symlinks.
[Browser upload](file-transfer-design.md) is a separate, explicit opt-in;
browsing alone does not grant writes. Downloading, replacing and deleting are
not offered by this browser panel. Disable it in the local
configuration and restart, or disable/revoke the device on the Relay to cut
off access. Updating only the Relay does not update Agents.
