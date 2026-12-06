# Local UI preview

Render the current server templates with deterministic sample data:

```sh
bash scripts/preview-ui.sh
```

Open `http://127.0.0.1:19480/`. The preview toolbar switches between the landing page, account, administrator devices, connection guide, authorization page, and empty account state. The administrator navigation includes all sections. `/docs` and `/account/login` are also available.

The exporter is opt-in (`//go:build ui_preview`). It renders the production templates and bundled assets directly; it does not start a Relay, read a real Relay state directory, or use account credentials. All fixture names, identities, tokens, usage figures, and dates are invented. The separate loopback server rejects POST requests. A preview-only script intercepts form submissions and external or download links while preserving normal navigation, dialogs, disclosure panels, copy buttons, language, and theme controls.

## Refreshing an existing preview

After changing templates or shared assets, regenerate the files and refresh the browser:

```sh
bash scripts/preview-ui.sh --export-only
```

The running preview server reads updated files on each request. By default, files go to `${XDG_CACHE_HOME:-$HOME/.cache}/cwc-ui-preview-20261206`. To use another output directory or port:

```sh
CWC_UI_PREVIEW_DIR=/absolute/path/to/preview \
CWC_UI_PREVIEW_PORT=19481 \
bash scripts/preview-ui.sh
```

The preview has no live filtering or saved mutations; account and administrator forms display a preview confirmation instead. OAuth retains its production native HTML/CSS rendering (including the current English copy) and receives only the separate preview toolbar and form guard. The toolbar's language and theme settings are local to the preview origin. Stop the foreground server with Ctrl+C.
