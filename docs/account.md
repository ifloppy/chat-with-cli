# User account

`/account` is the tenant-scoped control plane for both public and private OAuth
instances. It is intentionally separate from the operator-only `/admin` page.

A signed-in user can see devices owned by that account, explicit device
shares involving that account, its browser sessions, and its own OAuth token families. Users can rename or
disable their devices, permanently retire a device identity, revoke one of
their own OAuth grants, sign out other browser sessions, and change their
password. Re-enabling a disabled device requires the current account password
because it expands authority. Disabling, revoking a grant, signing out a
session, or permanently retiring a device only contracts authority and does
not require password re-entry; permanent device retirement still requires an
explicit `REVOKE` confirmation. Password changes revoke all existing OAuth
credentials and browser sessions for that account.

OAuth client registrations can be shared by multiple users. `/account`
therefore revokes the current user's token family rather than deleting the
underlying client registration. This prevents one tenant from disconnecting
other tenants that use the same MCP client.

On public instances the page displays the operator trust warning. Tenant
isolation does not protect a user from the Relay operator, who controls the
server software and can modify it to observe or alter MCP traffic. Self-host a
private Relay when this trust is unacceptable.

## Device sharing

On a public Relay, open **My devices** in `/account`, expand **Share device**
for a device you own, enter the recipient's existing CWC username, choose
the duration in hours (0 means no expiration), and confirm your own password.
The recipient must sign into their own CWC account and explicitly accept the
invitation in **Device invitations and shared access**. Pending invitations
expire after seven days; the access duration begins only on acceptance.

An accepted invitation permits the recipient to control that device using
their own OAuth-authorized account MCP endpoint (`/mcp`) or device-pinned
MCP endpoint. It never grants Agent identity, account ownership, permission
to rename/retire the device or re-share it through the account UI. The
recipient receives only the selected Relay tool families, intersected with
the Agent's existing capabilities. New invitations default to read-only;
Browser, Developer, Full and Custom permission profiles are available. Old
alpha.11 grants retain full access. This is not an OS sandbox: unrestricted
Shell, GUI input, file writes and arbitrary downstream MCPs can indirectly
perform other operations. Only invite trusted people.

The owner may revoke sharing at any time, the recipient may leave, and an
administrator can revoke a grant. New calls are denied immediately after
revocation/expiration. Already executed operations cannot be undone, and
previously started background processes may keep running. Disabling a device
blocks shared access while it is disabled; retiring the device or disabling
either account removes its shares. Private mode removes all cross-account
shares. Both the device MCP HTTP request/response and Agent WebSocket payloads
are charged to the device owner when metering is enabled. Account-only calls
(such as devices_list) remain charged to the authenticated caller.

## Exclusive control

The owner can switch each device between concurrent (default) and exclusive
control in the account page. In exclusive mode the first authorized call
acquires an account-scoped lease; calls renew it and it expires after five
idle minutes. The owner can take control, and the current controller can
release it, via the account page. A different account cannot take over while
the previous account still has a Relay RPC in flight. Lease state is memory
only and is reset on Relay restart. This does not lock the local OS or stop
already-started background processes. No additional operation history is stored.

## Account-local MCP device selectors

The device list and My account show a permanent short selector such as
d/1 for each owned or accepted shared device. IDs are local to the account,
allocated on first inventory, and never reassigned. You can set or clear a
personal alias (1–32 ASCII letters, digits, underscores or hyphens, beginning
with a letter); call with alias/laptop. Alias changes affect only your
account, not the device hostname or other users. Access is still validated
using the underlying device identity. Offline devices are never automatically
substituted; omit device only if exactly one enabled accessible device exists.
