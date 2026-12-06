#!/usr/bin/env bash
# Export the current production UI with invented fixture data, then serve it
# only on loopback. No Relay binary, configuration, credentials or state is used.
set -euo pipefail

cwc_repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cwc_preview_dir="${CWC_UI_PREVIEW_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/cwc-ui-preview-20261206}"
cwc_preview_port="${CWC_UI_PREVIEW_PORT:-19480}"
cd "$cwc_repo_root"
export CWC_UI_PREVIEW_DIR="$cwc_preview_dir"

go test -tags ui_preview ./internal/oauthserver -run '^TestRenderUIPreview$' -count=1 -v

if [[ "${1:-}" == "--export-only" ]]; then
  exit 0
fi
exec python3 scripts/preview-ui.py --directory "$cwc_preview_dir" --port "$cwc_preview_port"
