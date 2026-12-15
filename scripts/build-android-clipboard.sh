#!/usr/bin/env bash
# Build the standalone, dependency-free Android companion. This never installs it.
set -euo pipefail
repo=$(cd -- "$(dirname -- "$0")/.." && pwd)
app="$repo/android/clipboard"
sdk="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-$HOME/Android/Sdk}}"
tools="$sdk/build-tools/${ANDROID_BUILD_TOOLS:-36.0.0}"
jar="$sdk/platforms/android-36/android.jar"
out="${1:-$repo/dist/cwc-clipboard-android-unsigned.apk}"
[[ -r "$jar" && -x "$tools/aapt2" ]] || { echo "Android API 36 and Build Tools 36.0.0 required; check ANDROID_SDK_ROOT." >&2; exit 1; }
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
mkdir -p "$scratch/classes" "$(dirname -- "$out")"
javac --release 8 -classpath "$jar" -d "$scratch/classes" "$app"/src/org/chatwithcli/clipboard/*.java
find "$scratch/classes" -name '*.class' -print > "$scratch/inputs"
"$tools/d8" --min-api 26 --lib "$jar" --output "$scratch" @"$scratch/inputs"
"$tools/aapt2" link -I "$jar" --manifest "$app/AndroidManifest.xml" -o "$scratch/unpacked.apk"
python3 - "$scratch" <<'PY'
import os, sys, zipfile
base = sys.argv[1]
with zipfile.ZipFile(os.path.join(base, "unpacked.apk"), "a", compression=zipfile.ZIP_STORED) as apk:
    apk.write(os.path.join(base, "classes.dex"), "classes.dex")
PY
"$tools/zipalign" -f -p 4 "$scratch/unpacked.apk" "$out"
printf 'Unsigned APK: %s\nSign with the project release key before distribution.\n' "$out"
