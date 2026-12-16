# Remote file transfers

## Browser upload

In **My devices → Device tools → Remote files**, open a destination folder,
then choose or drop one file. The browser shows the target, device-confirmed
progress, approximate speed, cancellation before final commit, and the final
SHA-256. A conflict does not replace the existing destination. If a browser
loses its response during commit, refresh the folder before retrying.

This version accepts a single binary or text file of **0 to 32 MiB** in
**256 KiB** chunks. It needs a compatible Linux or Termux Agent, an enrolled
owner (not a share), and all three local settings in `[agent]`:

```toml
allow_file_write = true
allow_browser_files = true
allow_browser_uploads = true
```

The equivalent flags are `--allow-file-write --allow-browser-files
--allow-browser-uploads`. Specify the existing approved roots explicitly and
restart the Agent after editing the configuration. Filesystems that cannot
safely stage and atomically create the file are unsupported. Android app
storage and shared storage may have different filesystem capabilities.
Upgrading the Relay alone does not grant uploads, expand a root, or upgrade a
device. Disabling or revoking a device cuts off further upload operations;
once an already-authorized atomic save has happened it cannot be cancelled.

The browser sends binary chunks to the same-origin Relay. The device admits
one ordered bounded stream per upload and keeps an unnamed temporary file
until the size and SHA-256 match. Cancellation, connection loss, and the
inactivity deadline release the temporary file; browser-only network loss may
take until the idle deadline to be detected. The device drops idle uploads
after 90 seconds and active uploads after 10 minutes. An owner may have at
most two active uploads. The current workflow does **not** resume after a
refresh or connection loss, upload folders, download files, delete, rename,
or replace existing files.

## Suggested next steps for larger files and folders

**In the browser:** add a durable job list with a preflight view of the
actual device, rooted destination, names, size, free space and conflicts.
Show acknowledged versus committed bytes, rate, reconnecting state, and
whether a retry resumes or restarts. For folder jobs, show failed files and
permit retrying just those files. Do not retry an uncertain commit blindly
or fall back to overwriting.

**For MCP Agents:** keep `fs_write` and `fs_patch` for small text edits.
A separate transfer interface should accept an authorized source file(s)
or artifact handle and an explicitly authorized destination, returning a
job ID. Expose status, retry/resume and cancel; do not make a model read,
encode or concatenate the file. Declare supported sizes, counts, platforms
and quotas, distinguish denied/expired/conflict/cancelled/verified outcomes,
and return a checksum and stable final state.

**Data path:** 32 MiB requires 128 × 256 KiB chunks. Serial acknowledgement
costs at least 10.24 seconds at an 80 ms round trip, before copying or upload
bandwidth. The present browser leg is raw binary, but the internal Agent
JSON leg base64-expands data by about one-third. A future data channel
should use binary frames or authenticated HTTP streaming with bounded
buffers; measure throughput and cancellation latency before allowing a
small window of parallel chunks. Bind resumable checkpoints to device,
root, identity, manifest and file snapshot; send idempotent ranges and
validate the whole file before atomic publication. For folder transfers,
cap entry count, depth, total bytes and disk use, never follow links, and
make per-file versus whole-folder atomicity explicit.

Keep a budgeted Relay fallback for devices behind NAT. A direct path is an
optimization only where both endpoints explicitly authorize it: scope
short-lived URLs or tickets to the device and job, confirm peer identity,
bind upload/download method and size to the grant, and provide revocation.
Never advertise an unauthenticated public upload/download URL or open an
arbitrary remote-host connection. Browser download still needs its own
authorized, range-aware data path rather than returning file bytes in MCP
tool results.
