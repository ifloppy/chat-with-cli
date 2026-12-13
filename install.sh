#!/bin/sh
set -eu

REPO="${CHAT_WITH_CLI_REPO:-ifloppy/chat-with-cli}"
VERSION="${CHAT_WITH_CLI_VERSION:-latest}"

fail() { printf 'cwc installer: %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || fail "required command not found: $1"; }

need uname
case "$(uname -s)" in Linux) ;; *) fail 'supported platforms: Linux and Android (Termux)' ;; esac

# Android reports Linux to uname -s. Detect the Termux userspace explicitly;
# never install a glibc Linux binary into its Bionic environment.
OS=linux
case "${TERMUX__PREFIX:-${PREFIX:-}}" in
  /data/data/*/files/usr|/data/user/*/*/files/usr) OS=android ;;
esac
if [ -n "${TERMUX_VERSION:-}" ] || [ -n "${TERMUX_APP__PACKAGE_NAME:-}" ]; then
  OS=android
fi
if [ "$OS" = android ]; then
  TERMUX_PREFIX="${TERMUX__PREFIX:-${PREFIX:-}}"
  [ -n "$TERMUX_PREFIX" ] && [ -d "$TERMUX_PREFIX/bin" ] || fail 'Android installation requires a working Termux PREFIX'
  INSTALL_DIR="${CHAT_WITH_CLI_INSTALL_DIR:-$TERMUX_PREFIX/bin}"
else
  [ -n "${HOME:-}" ] || [ -n "${CHAT_WITH_CLI_INSTALL_DIR:-}" ] || fail 'HOME is unset; set CHAT_WITH_CLI_INSTALL_DIR explicitly'
  INSTALL_DIR="${CHAT_WITH_CLI_INSTALL_DIR:-$HOME/.local/bin}"
fi

case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) fail "unsupported architecture: $(uname -m)" ;;
esac
[ "$OS" != android ] || [ "$ARCH" = arm64 ] || fail "Android/Termux release binaries currently support ARM64 only (got $ARCH)"

need curl
need sha256sum
need awk
need sed
need mktemp
need install
need mkdir
need mv
need ln
need readlink

ASSET="chat-with-cli-$OS-$ARCH"
TMP=$(mktemp -d)
NEW=
cleanup() {
  [ -z "$NEW" ] || rm -f "$NEW"
  rm -rf "$TMP"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

download() {
  curl -fsSL --retry 2 --connect-timeout 15 "$1" -o "$2"
}

if [ "$VERSION" = latest ]; then
  download "https://api.github.com/repos/$REPO/releases?per_page=20" "$TMP/releases.json" ||
    fail 'cannot reach the GitHub releases API; check your connection or set CHAT_WITH_CLI_VERSION=vX.Y.Z'
  # The releases endpoint includes prereleases. Take the first tag, even
  # when the response is minified or there is no comma after the value.
  VERSION=$(awk 'match($0, /"tag_name"[[:space:]]*:[[:space:]]*"[^"]+"/) {
    tag = substr($0, RSTART, RLENGTH)
    sub(/^[^:]*:[[:space:]]*"/, "", tag)
    sub(/"$/, "", tag)
    print tag
    exit
  }' "$TMP/releases.json")
  case "$VERSION" in
    ''|*[!A-Za-z0-9._+-]*) fail 'no usable release tag found; set CHAT_WITH_CLI_VERSION=vX.Y.Z to choose a version' ;;
  esac
fi

BASE="https://github.com/$REPO/releases/download/$VERSION"
printf 'Downloading chat-with-cli %s for %s/%s...\n' "$VERSION" "$OS" "$ARCH"
if ! download "$BASE/$ASSET" "$TMP/$ASSET"; then
  fail "could not download $ASSET from $VERSION; check that the release publishes this platform"
fi
download "$BASE/SHA256SUMS" "$TMP/SHA256SUMS" ||
  fail "could not download SHA256SUMS for $VERSION; nothing was installed"
EXPECTED=$(awk -v f="$ASSET" '
  NF == 2 && ($2 == f || $2 == "*" f) { count++; hash = tolower($1) }
  END { if (count == 1 && length(hash) == 64 && hash !~ /[^0-9a-f]/) print hash }
' "$TMP/SHA256SUMS")
[ -n "$EXPECTED" ] || fail "expected exactly one valid SHA-256 for $ASSET in SHA256SUMS"
ACTUAL=$(sha256sum "$TMP/$ASSET" | awk '{print $1}')
[ "$EXPECTED" = "$ACTUAL" ] || fail 'SHA-256 verification failed'

mkdir -p "$INSTALL_DIR"
# Keep a single update/rollback target for existing installations and services.
# The relative command link follows every atomic replacement, including those
# performed by older chat-with-cli updaters.
DEST="$INSTALL_DIR/chat-with-cli"
COMMAND="$INSTALL_DIR/cwc"
[ ! -L "$DEST" ] || fail "refusing to replace symlink: $DEST"
[ ! -e "$DEST" ] || [ -f "$DEST" ] || fail "destination is not a regular file: $DEST"
NEW=$(mktemp "$INSTALL_DIR/.chat-with-cli.new.XXXXXXXX")
install -m 0755 "$TMP/$ASSET" "$NEW"
if [ -L "$COMMAND" ]; then
  [ "$(readlink "$COMMAND")" = chat-with-cli ] || fail "refusing to replace unrelated link: $COMMAND"
else
  [ ! -e "$COMMAND" ] || fail "command path already in use: $COMMAND"
  ln -sT chat-with-cli "$COMMAND" || fail "could not create command link: $COMMAND"
fi
mv -f "$NEW" "$DEST"
NEW=
printf 'Installed %s (legacy command: chat-with-cli)\nSHA256: %s\n' "$COMMAND" "$ACTUAL"
case ":${PATH:-}:" in
  *":$INSTALL_DIR:"*) printf 'Executable is already on PATH.\n' ;;
  *)
    if [ "$OS" = android ] && [ "$INSTALL_DIR" = "$TERMUX_PREFIX/bin" ] && [ -n "${HOME:-}" ]; then
      # A piped installer cannot modify the parent shell's PATH. Save a
      # guarded, idempotent entry for the next interactive Termux session.
      marker='# chat-with-cli Termux PATH'
      case "${SHELL:-}" in
        */zsh) profile="$HOME/.zshrc"; shell_type=posix ;;
        */fish) profile="$HOME/.config/fish/config.fish"; shell_type=fish ;;
        *) profile="$HOME/.bashrc"; shell_type=posix ;;
      esac
      if [ -L "$profile" ] || { [ -e "$profile" ] && [ ! -f "$profile" ]; }; then
        printf 'Could not update PATH: refusing non-regular shell profile %s\n' "$profile" >&2
      elif [ -f "$profile" ] && grep -Fqx "$marker" "$profile"; then
        printf 'Termux PATH entry already exists in %s.\n' "$profile"
      else
        mkdir -p "$(dirname "$profile")"
        if [ "$shell_type" = fish ]; then
          if printf '\n%s\n%s\n' "$marker" 'fish_add_path -g "$PREFIX/bin"' >> "$profile"; then
            printf 'Added Termux PATH entry to %s.\n' "$profile"
          fi
        else
          if printf '\n%s\n%s\n' "$marker" 'case ":$PATH:" in *":$PREFIX/bin:"*) ;; *) export PATH="$PREFIX/bin:$PATH" ;; esac' >> "$profile"; then
            printf 'Added Termux PATH entry to %s.\n' "$profile"
          fi
        fi
      fi
      printf 'Open a new Termux session to reload PATH. The command below works now.\n'
    else
      printf '%s is not on PATH. The command below works without changing your shell settings.\n' "$INSTALL_DIR"
    fi
    ;;
esac
# Don't point at a stale install earlier on PATH. Quote the actual destination
# for a copy/paste launch even with spaces or apostrophes in the directory.
if [ "$(command -v cwc || :)" = "$COMMAND" ]; then
  LAUNCH=cwc
else
  LAUNCH="'$(printf '%s' "$COMMAND" | sed "s/'/'\\\\''/g")'"
fi
printf '\nNothing was started automatically. Open the control center:\n  %s\n' "$LAUNCH"
printf 'On Dashboard, press Enter to set up, then Enter to start the Agent.\n'
if [ "$OS" = android ]; then
  printf 'In Termux, keep read-only access and use m for manual sign-in and startup.\n'
  printf 'Android does not provide the Linux systemd or desktop Computer Use backends.\n'
fi
