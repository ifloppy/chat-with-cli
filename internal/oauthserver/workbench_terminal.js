// No CDN, clipboard bridge, clickable links, or terminal-controlled titles.
// The only transport is the existing same-origin, grant-bound POST interface.
(() => {
  "use strict";
  const get = id => document.getElementById(id);
  const scope = get("session").dataset, screen = get("screen");
  const hostMode = scope.mode === "host";
  const ownerMode = hostMode || scope.mode === "owner";
  const nonce = document.currentScript.nonce;
  // xterm creates styles for its cell metrics and palette. Give only the
  // renderer its own document facade; do not loosen CSP or patch the page.
  const rendererDocument = new Proxy(document, {
    get(doc, key) {
      if (key === "createElement") return (...args) => {
        const node = doc.createElement(...args);
        if (node.localName === "style") node.nonce = nonce;
        return node;
      };
      const value = Reflect.get(doc, key);
      return typeof value === "function" ? value.bind(doc) : value;
    }
  });
  const term = new CwcVT.Terminal({
    documentOverride: rendererDocument,
    disableStdin: true, scrollback: 1500, cursorBlink: true,
    fontSize: 15, lineHeight: 1.16, fontFamily: "ui-monospace, monospace",
    theme: {
      background: "#101b2c", foreground: "#e5ebf6", cursor: "#7ee2c0",
      // Keep these in sync with the narrowly scoped CSP stylesheet hash.
      scrollbarSliderBackground: "#e5ebf633", scrollbarSliderHoverBackground: "#e5ebf666",
      scrollbarSliderActiveBackground: "#e5ebf680"
    },
    linkHandler: {activate() {}}
  });
  // Discard title, hyperlink and system clipboard sequences at the parser.
  for (const code of [0, 1, 2, 8, 52]) term.parser.registerOscHandler(code, () => true);
  const fit = new CwcVT.FitAddon();
  term.loadAddon(fit);
  term.open(screen);
  term.textarea.setAttribute("aria-label", "Terminal input");
  const encoder = new TextEncoder();
  const controller = new AbortController();
  const state = get("state");
  let active = true, sending = false, dimensions = "", timer;
  let pending = new Uint8Array(), pendingSize;
  const observer = new ResizeObserver(() => {
    clearTimeout(timer);
    timer = setTimeout(resize, 100);
  });
  async function post(action, fields = {}, leaving = false) {
    const body = new URLSearchParams(ownerMode ? {session: scope.id, ...fields} : {
      csrf_token: scope.csrf, route: scope.route, grant_id: scope.grant, session: scope.id, ...fields
    });
    const signal = AbortSignal.timeout(6000);
    const prefix = hostMode ? "/account/host-terminal/" : ownerMode ? "/account/private-terminal/" : "/account/workbench/terminal/";
    const res = await fetch(prefix + action, {
      headers: ownerMode ? {"X-CWC-Owner-CSRF": scope.csrf} : {},
      method: "POST", body, credentials: "same-origin", cache: "no-store",
      redirect: "error", keepalive: leaving,
      signal: leaving ? signal : AbortSignal.any([signal, controller.signal])
    });
    if (!res.ok) throw new Error("terminal unavailable");
    return res.json();
  }
  function end(message) {
    active = false;
    controller.abort();
    observer.disconnect();
    clearTimeout(timer);
    pending = new Uint8Array();
    state.textContent = message;
    for (const button of document.querySelectorAll("button")) button.disabled = true;
    term.dispose();
    screen.replaceChildren();
  }
  const lost = () => { if (active) end(ownerMode ? "Session ended. Request new device approval to start again." : "Session ended. Return to Workbench to start again."); };
  const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
  // Absorb bursts while staying below the existing 480/min operation quota.
  // Never retry an ambiguous write: the PTY may already have consumed it.
  function pace() {
    let next = 0;
    return async () => {
      const now = performance.now();
      next = Math.max(next, now - 2400) + 145;
      if (next > now) await delay(next - now);
    };
  }
  const paceRead = pace(), paceWrite = pace();
  async function poll() {
    try {
      while (active) {
        await paceRead();
        if (!active) return;
        const {Data} = await post("read");
        if (!active || !Data) continue;
        const bytes = Uint8Array.from(atob(Data), c => c.charCodeAt(0));
        await new Promise(resolve => term.write(bytes, resolve));
      }
    } catch { lost(); }
  }
  // Serialize resize and input; coalesce bursts at the byte boundary.
  async function flush() {
    if (sending || !active) return;
    sending = true;
    try {
      while (active && (pending.length || pendingSize)) {
        if (pendingSize) {
          const size = pendingSize;
          pendingSize = null;
          await post("resize", size);
          if (!active) return;
          get("size").textContent = size.cols + " × " + size.rows;
        }
        if (!pending.length) continue;
        await paceWrite();
        if (!active) return;
        const chunk = pending.slice(0, 8192);
        pending = pending.slice(chunk.length);
        const bytes = btoa(String.fromCharCode(...chunk))
          .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
        await post("write", {bytes});
      }
    } catch { lost(); } finally { sending = false; }
  }
  function input(bytes) {
    if (!active) return;
    if (bytes.length > 32768 - pending.length) {
      end("Input queue full. Session closed without retrying.");
      post("stop", {}, true).catch(() => {});
      return;
    }
    const combined = new Uint8Array(pending.length + bytes.length);
    combined.set(pending);
    combined.set(bytes, pending.length);
    pending = combined;
    flush();
  }
  function send(text) { input(encoder.encode(text)); }
  term.onData(send);
  term.onBinary(data => input(Uint8Array.from(data, c => c.charCodeAt(0))));
  function resize() {
    if (!active) return;
    const proposed = fit.proposeDimensions();
    if (!proposed) return;
    const cols = Math.max(10, Math.min(500, proposed.cols));
    const rows = Math.max(3, Math.min(300, proposed.rows));
    const key = cols + ":" + rows;
    if (dimensions === key) return;
    dimensions = key;
    term.resize(cols, rows);
    pendingSize = {cols, rows};
    return flush();
  }
  for (const [id, key] of Object.entries({
    escape: "\x1b", tab: "\t", left: "\x1b[D", up: "\x1b[A",
    down: "\x1b[B", right: "\x1b[C", interrupt: "\x03"
  })) {
    get(id).onclick = () => {
      if (!active) return;
      const applicationCursor = term.modes.applicationCursorKeysMode && key.startsWith("\x1b[");
      send(applicationCursor ? "\x1bO" + key.slice(-1) : key);
      term.focus();
    };
  }
  get("stop").onclick = async () => {
    if (!active) return;
    end("Stopping…");
    try { await post("stop", {}, true); state.textContent = "Stopped"; }
    catch { state.textContent = "Disconnected"; }
  };
  window.addEventListener("pagehide", () => {
    if (!active) return;
    end("Disconnected");
    post("stop", {}, true).catch(() => {});
  });
  poll();
  Promise.resolve(resize()).then(() => {
    if (!active) return;
    observer.observe(screen);
    term.options.disableStdin = false;
    for (const button of document.querySelectorAll("button")) button.disabled = false;
    state.textContent = "Connected";
    term.focus();
  });
})();
