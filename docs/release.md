# Local version and release workflow

The project publishes early alpha builds as GitHub prereleases. Version
state is explicit and reproducible:

1. `VERSION` is the human-maintained candidate version.
2. `internal/version/version.go` contains the same safe fallback for source
   builds and is overridden by the linker for packaged builds.
3. `mcpserver.Version`, CLI `version`, MCP client metadata, and Relay pages all
   read the shared value.
4. `make build VERSION=0.1.0-alpha.6` stamps a local candidate without
   changing source. `make check` runs tests, vet, and whitespace checks.

Before each release, update `VERSION`, update the fallback in
`internal/version/version.go`, add a dated entry to [the changelog](../CHANGELOG.md), run
`make check`, and create a signed/tagged commit. Do not publish a release or
enable an installer channel until the release artifacts and `SHA256SUMS` have
been built and reviewed.

The standalone Android companion is a separate, local signing step. Build
with `bash scripts/build-android-clipboard.sh` (SDK 36), sign with the
existing application keystore using `apksigner`, and compare the public
certificate fingerprint to [the device instructions](android-computer-use.md#one-shot-write-only-clipboard).
Never replace a missing signing identity with a CI-generated key. Upload only
`cwc-clipboard-android.apk` and `cwc-clipboard-android.apk.sha256` to the same
verified prerelease. Keep the signing identity, passwords and local pair
codes outside the repository. Increment Android versionCode for APK upgrades.

The workstation installer and `update` command are review-first. They only
change a local binary after an explicit apply flag and preserve a verified
`.previous` rollback copy.
