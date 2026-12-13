"use strict";
(() => {
  const start = document.querySelector("#start");
  const stop = document.querySelector("#stop");
  const status = document.querySelector("#status");
  const screen = document.querySelector("#screen");
  const paint = screen.getContext("2d", {alpha: false});
  const csrf = document.querySelector("meta[name=csrf]").content;
  const abort = new AbortController();
  let active = false;
  let receipt = "";
  let queue = Promise.resolve();
  let pending = 0;

  async function send(action, fields, timeout) {
    const ending = action === "stop";
    const response = await fetch("/current/" + action, {
      method: "POST",
      mode: "same-origin",
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
      headers: {"X-CWC-CSRF": csrf},
      body: new URLSearchParams(fields),
      keepalive: ending,
      signal: ending ? undefined : AbortSignal.any([abort.signal, AbortSignal.timeout(timeout)])
    });
    if (!response.ok) throw new Error("session unavailable");
    return response;
  }

  function end(reason) {
    if (!active) return;
    active = false;
    abort.abort();
    receipt = "";
    screen.width = 0;
    screen.hidden = true;
    stop.hidden = true;
    status.textContent = reason === "denied" ? "未获得设备授权" : "已结束控制";
    void send("stop", {}, 2000).catch(() => {});
  }

  async function refresh() {
    try {
      const response = await send("frame", {}, 4000);
      const next = response.headers.get("X-CWC-Frame");
      if (!next || response.headers.get("Content-Type") !== "image/jpeg") throw new Error();
      const image = await createImageBitmap(await response.blob());
      try {
        if (!active) return;
        if (image.width !== screen.width || image.height !== screen.height) {
          screen.width = image.width;
          screen.height = image.height;
        }
        paint.drawImage(image, 0, 0);
        screen.hidden = false;
        receipt = next;
        status.textContent = "正在控制";
      } finally {
        image.close();
      }
      setTimeout(() => { if (active) void refresh(); }, 230);
    } catch { end(); }
  }

  function input(fields) {
    if (!active || !receipt || pending >= 5) return;
    pending++;
    fields.frame = receipt;
    queue = queue.then(() => {
      if (active) return send("input", fields, 1500);
    }).catch(end).finally(() => pending--);
  }

  start.addEventListener("click", async () => {
    if (active || start.hidden) return;
    active = true;
    start.hidden = true;
    stop.hidden = false;
    status.textContent = "等待设备端确认选屏";
    try {
      await send("open", {confirm: "current-screen-and-input"}, 80000);
      if (active) void refresh();
    } catch { end("denied"); }
  });
  screen.addEventListener("click", event => {
    const box = screen.getBoundingClientRect();
    const x = Math.floor((event.clientX - box.left) * screen.width / box.width);
    const y = Math.floor((event.clientY - box.top) * screen.height / box.height);
    if (x >= 0 && y >= 0 && x < screen.width && y < screen.height) {
      screen.focus();
      input({op: "click", x, y});
    }
  });
  screen.addEventListener("keydown", event => {
    if (event.altKey || event.ctrlKey || event.metaKey || event.isComposing || event.repeat) return;
    const named = {Backspace: "BackSpace", ArrowLeft: "Left", ArrowRight: "Right", ArrowDown: "Down",
      ArrowUp: "Up", Enter: "Enter", Delete: "Delete", Home: "Home", End: "End"};
    const key = Array.from(event.key).length === 1 ? event.key : named[event.key];
    if (typeof key !== "string") return;
    event.preventDefault();
    input({op: "key", key});
  });
  stop.addEventListener("click", end);
  window.addEventListener("keydown", event => { if (event.key === "Escape") end(); });
  window.addEventListener("pagehide", end);
  document.addEventListener("visibilitychange", () => { if (document.hidden) end(); });
})();
