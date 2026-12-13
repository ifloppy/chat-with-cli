# Changelog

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
