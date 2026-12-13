#!/bin/sh
# Mock GitHub downloads and uname so the installer can be tested without
# network access, Android hardware, or changes outside a temporary directory.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
trap 'exit 1' HUP INT TERM

mkdir -p "$TMP/mock-bin" "$TMP/releases" "$TMP/linux-home" "$TMP/termux/bin"

cat > "$TMP/mock-bin/uname" <<'EOF'
#!/bin/sh
case "${1:-}" in
  -s) printf 'Linux\n' ;;
  -m) printf '%s\n' "${TEST_ARCH:-x86_64}" ;;
  *) exec /usr/bin/uname "$@" ;;
esac
EOF

cat > "$TMP/mock-bin/curl" <<'EOF'
#!/bin/sh
dest=
url=
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) shift; dest="$1" ;;
    -*) ;;
    *) url="$1" ;;
  esac
  shift
done
[ -n "$dest" ] || exit 2
name=${url##*/}
case "$url" in
  */releases\?per_page=20) name=releases.json ;;
  */download/*) [ -z "${TEST_TAG:-}" ] || [ "$url" = "https://github.com/ifloppy/chat-with-cli/releases/download/$TEST_TAG/$name" ] || exit 22 ;;
esac
[ -f "$TEST_ASSETS_DIR/$name" ] || exit 22
cp "$TEST_ASSETS_DIR/$name" "$dest"
EOF
chmod +x "$TMP/mock-bin/uname" "$TMP/mock-bin/curl"

printf 'linux amd64\n' > "$TMP/releases/chat-with-cli-linux-amd64"
printf 'linux arm64\n' > "$TMP/releases/chat-with-cli-linux-arm64"
printf 'android arm64\n' > "$TMP/releases/chat-with-cli-android-arm64"
(cd "$TMP/releases" && sha256sum chat-with-cli-* > SHA256SUMS)

run_install() {
  env -u PREFIX -u TERMUX_VERSION -u TERMUX__PREFIX -u TERMUX_APP__PACKAGE_NAME -u SHELL \
    -u CHAT_WITH_CLI_INSTALL_DIR -u CHAT_WITH_CLI_REPO -u TEST_TAG \
    PATH="$TMP/mock-bin:$PATH" \
    CHAT_WITH_CLI_VERSION=v0-test \
    TEST_ASSETS_DIR="$TMP/releases" \
    SHELL=/bin/bash \
    "$@" sh "$ROOT/install.sh"
}
check() {
  cmp "$1" "$2" >/dev/null || { printf 'mismatched file: %s\n' "$2" >&2; exit 1; }
}

# Linux selection and legacy default path.
run_install HOME="$TMP/linux-home" TEST_ARCH=x86_64 > "$TMP/linux.log"
check "$TMP/releases/chat-with-cli-linux-amd64" "$TMP/linux-home/.local/bin/chat-with-cli"

check "$TMP/releases/chat-with-cli-linux-amd64" "$TMP/linux-home/.local/bin/cwc"
[ "$(readlink "$TMP/linux-home/.local/bin/cwc")" = chat-with-cli ]

# Upgrade an old single-name installation, then simulate an atomic update
# and verify that both command names still select exactly one executable.
legacy="$TMP/legacy"
mkdir -p "$legacy"
printf 'old version\n' > "$legacy/chat-with-cli"
run_install HOME="$TMP/linux-home" CHAT_WITH_CLI_INSTALL_DIR="$legacy" TEST_ARCH=amd64 > /dev/null
check "$TMP/releases/chat-with-cli-linux-amd64" "$legacy/cwc"
printf '#!/bin/sh\nprintf "updated:%%s\\n" "$1"\n' > "$legacy/next"
chmod +x "$legacy/next"
mv -f "$legacy/next" "$legacy/chat-with-cli"
[ "$("$legacy/cwc" version)" = 'updated:version' ]
[ "$("$legacy/chat-with-cli" version)" = 'updated:version' ]

# A preexisting unrelated command or dangling link must never be repointed.
mkdir -p "$TMP/collision"
printf 'unrelated\n' > "$TMP/collision/cwc"
printf 'old\n' > "$TMP/collision/chat-with-cli"
if run_install HOME="$TMP/linux-home" CHAT_WITH_CLI_INSTALL_DIR="$TMP/collision" > "$TMP/collision.log" 2>&1; then
  echo 'unrelated cwc command was overwritten' >&2
  exit 1
fi
grep -Fxq 'unrelated' "$TMP/collision/cwc"
grep -Fxq 'old' "$TMP/collision/chat-with-cli"
mkdir -p "$TMP/dangling"
ln -s other "$TMP/dangling/cwc"
if run_install HOME="$TMP/linux-home" CHAT_WITH_CLI_INSTALL_DIR="$TMP/dangling" > "$TMP/dangling.log" 2>&1; then
  echo 'unrelated cwc symlink was followed' >&2
  exit 1
fi
[ "$(readlink "$TMP/dangling/cwc")" = other ]
[ ! -e "$TMP/dangling/chat-with-cli" ]

# A compact API response still chooses the first (possibly prerelease) tag.
# Verify the displayed command unquotes to the new binary, not a stale one.
printf '%s\n' '[{"tag_name":"v1.2.3-rc.2"},{"tag_name":"v1.1.0"}]' > "$TMP/releases/releases.json"
custom="$TMP/Doe's tools"
run_install HOME="$TMP/linux-home" CHAT_WITH_CLI_VERSION=latest TEST_TAG=v1.2.3-rc.2 \
  CHAT_WITH_CLI_INSTALL_DIR="$custom" TEST_ARCH=amd64 > "$TMP/custom.log"
check "$TMP/releases/chat-with-cli-linux-amd64" "$custom/chat-with-cli"
launch=$(sed -n '/Open the control center:/{n;p;}' "$TMP/custom.log")
[ "$(sh -c "printf '%s' $launch")" = "$custom/cwc" ]
PATH="$TMP/linux-home/.local/bin:$PATH" run_install HOME="$TMP/linux-home" TEST_ARCH=x86_64 > "$TMP/path.log"
grep -Fxq '  cwc' "$TMP/path.log"
PATH="$TMP/linux-home/.local/bin:$custom:$PATH" run_install HOME="$TMP/linux-home" \
  CHAT_WITH_CLI_INSTALL_DIR="$custom" TEST_ARCH=arm64 > "$TMP/shadow.log"
grep -Fxq "$launch" "$TMP/shadow.log"

# Missing release metadata must not look like a completed install.
if run_install HOME="$TMP/linux-home" CHAT_WITH_CLI_VERSION=latest TEST_ASSETS_DIR="$TMP/no-assets" \
  > "$TMP/no-metadata.log" 2>&1; then
  echo 'Missing release metadata was incorrectly accepted' >&2
  exit 1
fi
grep -Fq 'CHAT_WITH_CLI_VERSION=' "$TMP/no-metadata.log"
check "$TMP/releases/chat-with-cli-linux-amd64" "$TMP/linux-home/.local/bin/chat-with-cli"

# Termux selection must not accidentally install the Linux ARM64 build.
run_install HOME="$TMP/termux" TERMUX_VERSION=0.119 PREFIX="$TMP/termux" TEST_ARCH=aarch64 > "$TMP/termux.log"
check "$TMP/releases/chat-with-cli-android-arm64" "$TMP/termux/bin/chat-with-cli"
check "$TMP/releases/chat-with-cli-android-arm64" "$TMP/termux/bin/cwc"
grep -q 'Android does not provide' "$TMP/termux.log"
# If PATH is missing the default Termux bin directory, the next Bash session
# must load it automatically, without creating duplicate entries on reruns.
grep -q '^# chat-with-cli Termux PATH$' "$TMP/termux/.bashrc"
grep -Fq 'export PATH="$PREFIX/bin:$PATH"' "$TMP/termux/.bashrc"
run_install HOME="$TMP/termux" TERMUX_VERSION=0.119 PREFIX="$TMP/termux" TEST_ARCH=aarch64 > /dev/null
[ "$(grep -c '^# chat-with-cli Termux PATH$' "$TMP/termux/.bashrc")" -eq 1 ]
# In a normal Termux PATH, the newly installed binary is immediately
# discoverable without writing any shell configuration.
mkdir -p "$TMP/fresh-home"
PATH="$TMP/termux/bin:$PATH" run_install HOME="$TMP/fresh-home" TERMUX_VERSION=0.119 PREFIX="$TMP/termux" TEST_ARCH=aarch64 > /dev/null
[ ! -e "$TMP/fresh-home/.bashrc" ]
# Fish users get fish syntax instead of POSIX export syntax.
mkdir -p "$TMP/fish-home"
run_install HOME="$TMP/fish-home" SHELL="$TMP/termux/bin/fish" TERMUX_VERSION=0.119 PREFIX="$TMP/termux" TEST_ARCH=aarch64 > /dev/null
grep -Fq 'fish_add_path -g "$PREFIX/bin"' "$TMP/fish-home/.config/fish/config.fish"

# Explicit installation directory overrides the Termux default.
mkdir -p "$TMP/other-bin"
run_install HOME="$TMP/termux" TERMUX_VERSION=0.119 PREFIX="$TMP/termux" TEST_ARCH=aarch64 \
  CHAT_WITH_CLI_INSTALL_DIR="$TMP/other-bin" > /dev/null
check "$TMP/releases/chat-with-cli-android-arm64" "$TMP/other-bin/chat-with-cli"

# Unsupported Android architecture fails before any download.
if run_install HOME="$TMP/termux" TERMUX_VERSION=0.119 PREFIX="$TMP/termux" TEST_ARCH=x86_64 > "$TMP/unsupported.log" 2>&1; then
  echo 'Android x86_64 was incorrectly accepted' >&2
  exit 1
fi
grep -q 'support ARM64 only' "$TMP/unsupported.log"

# A missing Android release asset must fail clearly without touching the binary.
mkdir -p "$TMP/missing"
cp "$TMP/releases/SHA256SUMS" "$TMP/missing/SHA256SUMS"
if run_install HOME="$TMP/termux" TERMUX_VERSION=0.119 PREFIX="$TMP/termux" TEST_ARCH=aarch64 \
  TEST_ASSETS_DIR="$TMP/missing" > "$TMP/missing.log" 2>&1; then
  echo 'missing release asset was incorrectly accepted' >&2
  exit 1
fi
grep -q 'check that the release publishes this platform' "$TMP/missing.log"
check "$TMP/releases/chat-with-cli-android-arm64" "$TMP/termux/bin/chat-with-cli"

# Checksum failure must not overwrite the previously installed version.
mkdir -p "$TMP/tampered"
cp "$TMP/releases/"* "$TMP/tampered/"
printf 'tampered\n' >> "$TMP/tampered/chat-with-cli-android-arm64"
if run_install HOME="$TMP/termux" TERMUX_VERSION=0.119 PREFIX="$TMP/termux" TEST_ARCH=aarch64 \
  TEST_ASSETS_DIR="$TMP/tampered" > "$TMP/tampered.log" 2>&1; then
  echo 'tampered download was incorrectly accepted' >&2
  exit 1
fi
grep -q 'SHA-256 verification failed' "$TMP/tampered.log"
check "$TMP/releases/chat-with-cli-android-arm64" "$TMP/termux/bin/chat-with-cli"

# Reject ambiguous manifests, even when the first matching hash is correct.
mkdir -p "$TMP/duplicate"
cp "$TMP/releases/"* "$TMP/duplicate/"
grep 'chat-with-cli-android-arm64' "$TMP/releases/SHA256SUMS" >> "$TMP/duplicate/SHA256SUMS"
if run_install HOME="$TMP/termux" TERMUX_VERSION=0.119 PREFIX="$TMP/termux" TEST_ARCH=aarch64 \
  TEST_ASSETS_DIR="$TMP/duplicate" > "$TMP/duplicate.log" 2>&1; then
  echo 'Duplicate checksum was incorrectly accepted' >&2
  exit 1
fi
grep -q 'exactly one valid SHA-256' "$TMP/duplicate.log"
check "$TMP/releases/chat-with-cli-android-arm64" "$TMP/termux/bin/chat-with-cli"

# Never replace a symlinked destination.
rm "$TMP/termux/bin/chat-with-cli"
ln -s "$TMP/releases/chat-with-cli-android-arm64" "$TMP/termux/bin/chat-with-cli"
if run_install HOME="$TMP/termux" TERMUX_VERSION=0.119 PREFIX="$TMP/termux" TEST_ARCH=aarch64 > "$TMP/symlink.log" 2>&1; then
  echo 'symlink destination was incorrectly accepted' >&2
  exit 1
fi
grep -q 'refusing to replace symlink' "$TMP/symlink.log"

printf 'Installer tests passed (Linux, Termux, cwc/legacy, collision, PATH, release tags, missing asset, SHA-256, symlink).\n'
