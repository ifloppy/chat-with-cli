# Install and lifecycle

## One-command workstation install

For a normal unprivileged Linux workstation:

```bash
curl -fsSL https://raw.githubusercontent.com/ifloppy/chat-with-cli/main/install.sh | sh
```

After the verified binary is installed, the shortest path is:

```bash
chat-with-cli ui
```

The interactive terminal hub uses `https://chat-with-cli.iruanp.com` as its
default Relay and lets you replace it before writing the Agent configuration.
The same UI opens when `chat-with-cli` is run without arguments in an
interactive terminal.

The bootstrap script detects Linux amd64/arm64 and Termux on Android arm64,
resolves the newest GitHub release (including prereleases), downloads the matching
binary and `SHA256SUMS`, verifies SHA-256, and atomically installs to
`~/.local/bin/chat-with-cli` on Linux or `$PREFIX/bin/chat-with-cli` in Termux.
The Termux default is already on PATH in a normal session. If PATH is missing
that directory, the installer idempotently updates the active Bash, Zsh, or
Fish startup file; reopening the shell applies the change. Because the
installer runs as a child (`curl | sh`), it cannot alter the current parent
shell's environment automatically.
It does **not** use sudo, start an Agent, or enable a service. Review
`install.sh` first if you do not want to execute a network-delivered script
directly. Pin a release with `CHAT_WITH_CLI_VERSION=vX.Y.Z` or choose another
destination with `CHAT_WITH_CLI_INSTALL_DIR=/path`.

## Termux on Android (arm64)

Install the minimal download and checksum prerequisites, then run the same
one-command installer:

```sh
pkg install -y curl coreutils
curl -fsSL https://raw.githubusercontent.com/ifloppy/chat-with-cli/main/install.sh | sh
```

Termux is detected from its environment and the installer selects
`chat-with-cli-android-arm64`, built using the Android NDK with CGO enabled
for Android's DNS resolver. Do not substitute the `linux-arm64` release: it
is not an Android/Termux binary. **The selected GitHub release must contain
the Android asset and its checksum**; releases published before Android support
are not retroactively compatible.

To install the **latest pushed main-branch fix** before a tagged Release exists,
use the source installer instead. It installs missing Termux Go/Clang/Git
packages, builds a native Android binary, and replaces the old executable only
after a successful build (which needs more storage and time than a release download):

```sh
pkg install -y curl coreutils
curl -fsSL https://raw.githubusercontent.com/ifloppy/chat-with-cli/main/scripts/install-termux-source.sh | sh
```

For a minimal read-only connection (does not start a background service):

```sh
mkdir -p "$HOME/projects"
chat-with-cli agent setup --device termux-phone --root "$HOME/projects" --profile read-only
chat-with-cli connect --manual-oauth
```

File operations use a guarded, component-by-component `openat` path walk
instead of `openat2`, which some Android seccomp policies terminate with
`SIGSYS`. This does **not** promise full Android runtime compatibility. In particular,
PTY shell execution still uses `/bin/sh` and needs a separate Termux runtime
fix. Android has no Linux systemd or desktop Computer Use backends.
For native screenshot and touch support, see [Android Computer Use in Termux](android-computer-use.md).
Agent authentication, PTY operation, and background survival still need
real-device testing. Do not enable shell execution before those issues
are addressed; `--root` does **not** sandbox arbitrary shell commands.

## Install the Relay binary

Preview the exact destination and release asset:

```bash
chat-with-cli relay install --version latest
```

Apply the install only after review:

```bash
sudo chat-with-cli relay install --version latest --apply
```

`latest` resolves the newest non-draft GitHub release, including prereleases.
For reproducible deployment, provide an explicit tag such as
`--version v0.1.0-alpha.5`.

The installer downloads the Linux amd64/arm64 binary and `SHA256SUMS` from the
same concrete GitHub release, verifies the published SHA-256 entry, and then
atomically replaces the destination. It never executes downloaded shell code.

## Optional systemd unit

To also write the hardened Relay unit:

```bash
sudo chat-with-cli relay install --version latest --apply --write-systemd
```

The command only writes the unit. It does **not** run `daemon-reload`, enable,
or start the service. Existing units are not overwritten unless
`--force-systemd` is explicitly supplied. Run `chat-with-cli relay setup` to
create `/etc/chat-with-cli/config.toml` and the one-time setup token before
starting the unit.

## Update

Preview:

```bash
chat-with-cli update --version latest
```

Apply:

```bash
sudo chat-with-cli update --version latest --apply
```

Before replacement the current binary is copied to `<binary>.previous` and a
local `<binary>.previous.sha256` is written. No service is restarted.

## Rollback

Preview:

```bash
chat-with-cli rollback
```

Restore the local previous binary:

```bash
sudo chat-with-cli rollback --apply
```

Rollback verifies the local sidecar checksum before restoring the backup. A
modified or symlinked backup/destination is rejected. State/config files are
not rolled back automatically; follow release-specific migration notes before
rolling a binary back across a state-format migration.

Checksums protect release/download integrity but do not make a compromised
GitHub repository or account trustworthy. Protect the project release account
and review release provenance for high-value deployments.

### Updating native Termux

Run `chat-with-cli update` to install the latest checksum-verified Android ARM64 release, or `chat-with-cli update --check` to preview. The running Agent is not restarted; restart it explicitly to use the new binary. No root or local compiler is required.


### Resume interrupted setup (all workstation platforms)

Repeat the same `chat-with-cli agent setup` command to resume without
replacing identical settings or the device identity. To review or change
existing settings, run `chat-with-cli agent setup --interactive` in a local
terminal. The TUI setup menu is also available on every supported workstation.
Use `chat-with-cli login --ensure` to reuse or refresh the existing OAuth
session or complete authorization if it is missing. If browser authorization
fails, retry or use `chat-with-cli login --ensure --manual-oauth`.
