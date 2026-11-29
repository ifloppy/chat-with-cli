# Upgrade and rollback

Upgrade the Relay and Agent independently only after checking compatibility and keeping existing configuration/state backups. The Relay enforces a process-lifetime state lease, so the replacement process can take over the state directory only after the old writer exits.

## Binary update

`chat-with-cli update` on Linux is review-only unless `--apply` is supplied. On native ARM64 Termux it downloads the Android release and applies the verified update by default (no root, compiler or systemd required):

```sh
chat-with-cli update
chat-with-cli update --check    # preview without downloads or writes
chat-with-cli rollback --apply # restore previous binary
```

Linux:

```bash
chat-with-cli update --version latest
sudo chat-with-cli update --version latest --apply
```

The apply path resolves a concrete release tag, downloads the Linux binary and
that release's `SHA256SUMS`, verifies the asset, saves the current binary as
`<binary>.previous` with a local checksum sidecar, and atomically installs the
new binary. It never restarts services automatically.

For a deterministic deployment, use an explicit tag instead of `latest`.

After replacing a Relay binary:

1. Review the release notes and state-format migration notes.
2. Restart exactly one Relay process when you choose to activate the update.
3. Run `chat-with-cli doctor`.
4. Check `/health`, OAuth metadata, Agent connectivity, and authenticated
   `tools/list`.
5. Refresh tools in MCP clients after descriptor changes.

## Rollback

Preview and apply rollback separately:

```bash
chat-with-cli rollback
sudo chat-with-cli rollback --apply
```

The backup checksum is verified before restoration. The command changes only
the binary and never restarts a service. If a newer release migrated persistent
state, follow that release's rollback instructions rather than restoring an old
binary against incompatible state.

## Migrating alpha.4 Agent identities

Alpha.4 Agents are bearer-only and current Relays reject them by default. Keep
the old Agent stopped while preparing the upgrade. If a live transition is
strictly necessary, temporarily set `relay.allow_legacy_unbound_agents = true`;
treat that period as reduced security. Run current `agent setup` to generate a
new Ed25519 identity and derived immutable ID, complete `login`, connect and
verify the new device as **PoP bound** in `/admin`, then **Revoke permanently**
the old device. Remove the migration flag immediately afterward. Permanent
revocation retires the old identity; reconnecting requires a new key and ID.
