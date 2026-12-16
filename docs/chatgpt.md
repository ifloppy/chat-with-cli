# ChatGPT and MCP compatibility

Use the stable account MCP resource URL:

```text
https://relay.example/mcp
```

After OAuth, the account endpoint exposes devices_list and returns stable
account-local selectors such as d/1. Pass the selector as the device string
on workstation tool calls. The original immutable ID, canonical route and a
unique display name still work. You can set a personal alias in My account,
including for accepted shared devices, and use alias/laptop for example.
Aliases are mutable; use the short selector for durable automation.

Omit device only when exactly one enabled accessible device exists. Offline
but enabled devices count: the Relay must not silently switch to another
machine just because one is offline. Multiple eligible devices require an
explicit selector. The Relay stays stateless and revalidates access on each
request. Short IDs are assigned on the first inventory read, stored with
the account, never recycled, and unaffected by device renames, disconnection
or Relay restart. A disabled or revoked device cannot be used via any selector.
Use https://relay.example/mcp/id/<immutable-device-id> only when intentionally
pinning an OAuth grant to one workstation.

Configure the client for OAuth. The Relay publishes protected-resource
metadata, authorization-server metadata, Dynamic Client Registration, PKCE
S256, and resource-bound `mcp` access tokens. Do not put an access token in the
endpoint URL.

## Add the remote MCP server to your AI client

On ChatGPT web, use the account endpoint above and OAuth. In the legacy Apps
interface, open Settings > Apps > Advanced settings > Developer mode (when
available), return to Apps, choose Create, and enter the name and URL. Review
the warning, scan tools and authorize with your CWC account. In the newer
Plugins interface, choose Add custom MCP server from the plus menu and follow
the OAuth setup; this may not require Developer mode. Select the app or plugin
in a conversation. Availability and administrator approvals depend on the
account, plan, and workspace. See the [official ChatGPT guide](https://help.openai.com/en/articles/12584461).

CWC uses remote Streamable HTTP MCP rather than a provider-specific protocol.
For Claude, use a custom remote connector and OAuth if available. Other
clients need compatible OAuth discovery, dynamic client registration and
PKCE. For Codex CLI, use:

```sh
codex mcp add chat-with-cli --url https://relay.example/mcp
```

Check the client authorization and discover tools before invoking
`devices_list` and `system_info`. Do not assume every client implements the
same tool, image or action-approval capabilities.

## What the server advertises

A device-pinned endpoint exposes 34 native tools for a legacy Agent, or 38
when Gateway capability negotiation succeeds. The account `/mcp` endpoint adds
`devices_list` and conditionally advertises the four Gateway tools, with a
optional `device` selector added to their input schemas. Every descriptor has a name, human-readable title,
description, input schema, and explicit read-only/destructive/open-world
annotations. Screenshot tools return MCP image content rather than base64 text
inside a normal text result.

The repository test covers a raw stateless HTTP `initialize` followed by
`tools/list`. This proves what the Relay-side server sends; it cannot control a
client's cache, account policy, plan, or safety filtering.

## If the client shows zero tools

1. Prefer the stable `/mcp` account endpoint and confirm the OAuth resource is
   exactly the same URL. `tools/list` does not require an Agent to be online.
2. Confirm `/health`, OAuth metadata, protected-resource metadata, and the MCP
   challenge are not HTML challenge pages.
3. Reconnect or use the client's **Refresh tools** action after a descriptor
   change. A cached tool list can outlive a successful OAuth login.
4. Run `cwc doctor --relay ... --device-id ...`. For a separately
   issued MCP bearer token, add `--mcp-token`; this performs authenticated
   `initialize` and `tools/list` checks without displaying the token.
5. If the server-side raw check returns 35/39 on `/mcp` (or 34/38 on a device-pinned
   endpoint) while the client still shows zero, refresh/re-add the client. Relay
   discovery diagnostics log only RPC method, path, and status by default; set
   `CHAT_WITH_CLI_MCP_DIAGNOSTICS=0` to disable them. Never log Authorization
   headers, OAuth form bodies, or full callback URLs.

The compatibility regression sequence is intentionally narrow: minimal
descriptor, schema, output schema, title/annotations, tool count, then client
refresh. This repository does not claim that a particular external ChatGPT
cache or plan policy is fixed by descriptor changes alone.

### Actions are empty after OAuth or after a tool update

ChatGPT keeps a reviewed snapshot of an app's MCP actions. After changing app permissions/action controls or after the Relay changes its tool definitions, use **Refresh** / **Scan tools** in the app settings to pull the current action set. A successful OAuth login alone does not force the ChatGPT UI to replace its stored action snapshot.

For Relay-side diagnosis, `server/discover` and `tools/list` returning HTTP 200 means action discovery succeeded; an Actions panel that updates only after Refresh is then a ChatGPT-side refresh/state issue rather than an MCP transport failure.

## File tool byte budgets

`fs_read` defaults to **65,536 bytes** per call, with an effective range
of **1 to 262,144 bytes** on a stock Agent. Omitting `limit` or passing a
non-positive number chooses the default; a larger value is clamped. Use
`system_info.max_read_chunk_bytes` for the connected device and
`next_offset` to continue. `offset` is a non-negative byte position and
defaults to zero. Values beyond EOF are clamped; use values up to
9,007,199,254,740,991 for exact JSON interoperability even though the
Agent uses a signed 64-bit integer internally. The
64 MiB snapshot-hash threshold is separate from the per-call read limit.

`fs_write.content` is UTF-8 text. The MCP HTTP endpoint limits the
**whole encoded JSON-RPC body** to **8,388,608 bytes (8 MiB)**; the Agent
also limits the serialized tool arguments to that size. JSON syntax,
escaping, path, selector and other fields count against their respective
budgets. This is not a standalone content limit, a character limit or a
guarantee that 8 MiB of text will fit. Paths also follow the device's own
filesystem limits. `expected_sha256`, when supplied, is 64 hexadecimal
digits after trimming whitespace. Use `fs_patch` for small code edits;
resumable binary and directory transfer uses a separate design, not
text or base64 embedded in repeated file writes.

The MCP schema includes a standard offset minimum and numeric read
default. CWC's `x-cwc-*` annotations describe effective read and
encoded-byte budgets without changing the existing clamping or adding a
new per-field write limit.
