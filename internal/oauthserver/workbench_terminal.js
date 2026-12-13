// Deliberately render text, not HTML or terminal escape commands.
(() => {
  "use strict";
  const get = id => document.getElementById(id);
  const scope = get("session").dataset, screen = get("screen"), line = get("line");
  const decoder = new TextDecoder();
  let active = true, dimensions = "", timer, queue = Promise.resolve(), waiting = 0;
  function end(message) {
    active = false;
    clearTimeout(timer);
    get("state").textContent = message;
    for (const id of ["send", "line", "interrupt", "stop"]) get(id).disabled = true;
  }
  async function post(action, fields = {}, leaving = false) {
    const body = new URLSearchParams({
      csrf_token: scope.csrf, route: scope.route, grant_id: scope.grant, session: scope.id, ...fields
    });
    const res = await fetch("/account/workbench/terminal/" + action, {
      method: "POST", body, credentials: "same-origin", cache: "no-store",
      redirect: "error", keepalive: leaving, signal: AbortSignal.timeout(6000)
    });
    if (!res.ok) throw new Error("terminal unavailable");
    return res.json();
  }
  const lost = () => { if (active) end("Session ended. Return to Workbench to start again."); };
  async function poll() {
    try {
      while (active) {
        const {Data} = await post("read");
        if (!active || !Data) continue;
        const text = decoder.decode(Uint8Array.from(atob(Data), c => c.charCodeAt(0)), {stream:true});
        const bottom = screen.scrollHeight - screen.scrollTop - screen.clientHeight < 28;
        screen.textContent = (screen.textContent + text.replace(/\r/g, "")
          .replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/g, "")).slice(-131072);
        if (bottom) screen.scrollTop = screen.scrollHeight;
      }
    } catch { lost(); }
  }
  // Serialize typed lines, interrupts and resize events. A command entered
  // immediately after Ctrl+C must not disappear behind an in-flight write.
  function enqueue(action) {
    if (!active || waiting >= 8) return false;
    waiting++;
    if (waiting === 8) get("send").disabled = line.disabled = true;
    queue = queue.then(async () => { if (active) await action(); })
      .catch(lost).finally(() => {
        waiting--;
        if (active && waiting < 8) get("send").disabled = line.disabled = false;
      });
    return true;
  }
  function send(data) {
    if (enqueue(() => post("write", {data})) && data !== "\x03") line.value = "";
  }
  async function resize() {
    if (!active) return;
    const cols = Math.max(10, Math.min(500, Math.floor((screen.clientWidth - 32) / 8.5)));
    const rows = Math.max(3, Math.min(300, Math.floor((screen.clientHeight - 32) / 21)));
    const next = cols + " × " + rows;
    if (next === dimensions) return;
    if (!enqueue(async () => {
      await post("resize", {cols, rows});
      dimensions = next;
      get("size").textContent = next;
    })) timer = setTimeout(resize, 120);
    await queue;
  }
  line.onkeydown = e => {
    if (e.isComposing || e.repeat) return;
    if (e.key === "Enter") { e.preventDefault(); send(line.value + "\r"); }
    if (e.ctrlKey && e.key === "c" && line.selectionStart === line.selectionEnd) {
      e.preventDefault(); send("\x03");
    }
  };
  get("send").onclick = () => send(line.value + "\r");
  get("interrupt").onclick = () => send("\x03");
  get("stop").onclick = async () => {
    if (!active) return;
    end("Stopping…");
    try { await post("stop"); end("Stopped"); } catch { end("Disconnected"); }
  };
  window.addEventListener("pagehide", () => {
    if (!active) return;
    end("Disconnected");
    post("stop", {}, true).catch(() => {});
  });
  window.addEventListener("resize", () => { clearTimeout(timer); timer = setTimeout(resize, 120); });
  poll();
  resize().then(() => {
    if (!active) return;
    for (const id of ["send", "line", "interrupt", "stop"]) get(id).disabled = false;
    get("state").textContent = "Connected";
    line.focus();
  });
})();
