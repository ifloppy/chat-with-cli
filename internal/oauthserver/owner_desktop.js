"use strict";
(() => {
  const start = document.querySelector("#start");
  const stop = document.querySelector("#stop");
  const password = document.querySelector("#password");
  const endpoint = password ? "/account/host-desktop/" : "/account/private-desktop/";
  const status = document.querySelector("#status");
  const screen = document.querySelector("#screen");
  const paint = screen.getContext("2d", {alpha: false});
  const csrf = document.querySelector("meta[name=csrf]").content;
  const details = document.querySelector("#details");
  const hint = document.querySelector("#hint");
  const abort = new AbortController();
  let active = false;
  let receipt = "";
  let queue = Promise.resolve();
  let pending = 0;
  let gesture = null;

  async function send(action, fields, timeout) {
    const ending = action === "stop";
    const response = await fetch(endpoint + action, {
      method: "POST",
      mode: "same-origin",
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
      headers: {"X-CWC-Owner-CSRF": csrf},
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
    // Keep approval alive until the stop reaches the server. Aborting it
    // first can race a late stop against HTTP request cleanup.
    const fallback = setTimeout(() => abort.abort(), 2000);
    receipt = "";
    screen.width = 0;
    screen.hidden = true;
    stop.hidden = true;
    status.textContent = reason === "denied" ? "未获得设备授权" : "已结束控制";
    gesture = null;
    hint.textContent = password ? "画面已清除。如需重试，请结束其他正在操作设备的任务，确认本机可用后刷新本页。" :
      "画面已清除。如需再次连接，请在设备上重新启动独占桌面 Agent，然后刷新本页。";
    void send("stop", {}, 2000).catch(() => {}).finally(() => {
      clearTimeout(fallback);
      abort.abort();
    });
  }

  async function refresh() {
    if (gesture && performance.now() - gesture.at < 950) {
      setTimeout(() => { if (active) void refresh(); }, 80);
      return;
    }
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
        details.hidden = true;
        screen.hidden = false;
        receipt = next;
        status.textContent = "正在控制当前桌面";
        hint.textContent = (password ? "支持左右键、短拖、滚轮、单键及常用 Ctrl 编辑键。复制粘贴只使用设备剪贴板。" : "点击画面后可输入单个按键。") +
          "按 Esc、离开此页或切换标签页会结束控制。";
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
    const intent = {confirm:"yes", purpose:start.dataset.purpose, route:start.dataset.route, input:"yes"};
    if (password) {
      if (!password.reportValidity()) return;
      intent.password = password.value;
      password.value = "";
      password.disabled = true;
      hint.textContent = "仅在本机 CWC 窗口输入本次确认码：" + start.dataset.code;
    }
    active = true;
    start.hidden = true;
    stop.hidden = false;
    status.textContent = "等待设备端确认选屏";
    try {
      const result = send("approve", intent, 152000);
      delete intent.password;
      await result;
      if (active) void refresh();
    } catch { end("denied"); }
  });
  function point(event) {
    const box = screen.getBoundingClientRect();
    const x = Math.floor((event.clientX - box.left) * screen.width / box.width);
    const y = Math.floor((event.clientY - box.top) * screen.height / box.height);
    return x >= 0 && y >= 0 && x < screen.width && y < screen.height ? {x, y} : null;
  }
  if (!password) {
    screen.addEventListener("click", event => {
      const p = point(event);
      if (p) { screen.focus(); input({op:"click", ...p}); }
    });
  } else {
    // The device sees only a complete gesture. Never send a held key or button.
    screen.addEventListener("contextmenu", event => event.preventDefault());
    screen.addEventListener("pointerdown", event => {
      const p = point(event);
      if (p && event.isPrimary && (event.button === 0 || event.button === 2)) {
        screen.focus();
        gesture = {p, button:event.button, id:event.pointerId, at:performance.now()};
        screen.setPointerCapture(event.pointerId);
      }
    });
    screen.addEventListener("lostpointercapture", () => { gesture = null; });
    screen.addEventListener("pointerup", event => {
      const start = gesture;
      gesture = null;
      const p = point(event);
      if (!p || !start || start.button !== event.button || start.id !== event.pointerId || performance.now() - start.at > 950) return;
      if (Math.hypot(p.x - start.p.x, p.y - start.p.y) > 4) {
        if (start.button !== 0) return;
        input({op:"drag", ...start.p, x2:p.x, y2:p.y});
      } else input({op:start.button === 2 ? "right" : "click", ...p});
    });
    let lastWheel = -Infinity;
    screen.addEventListener("wheel", event => {
      const p = point(event);
      if (!p || event.ctrlKey || !event.deltaY) return;
      event.preventDefault();
      if (performance.now() - lastWheel < 85) return;
      lastWheel = performance.now();
      input({op:event.deltaY > 0 ? "wheelDown" : "wheelUp", ...p});
    }, {passive:false});
  }
  screen.addEventListener("keydown", event => {
    if (event.altKey || event.metaKey || event.isComposing || event.repeat) return;
    const named = {Backspace: "BackSpace", ArrowLeft: "Left", ArrowRight: "Right", ArrowDown: "Down",
      ArrowUp: "Up", Enter: "Enter", Delete: "Delete", Home: "Home", End: "End"};
    const key = Array.from(event.key).length === 1 ? event.key : named[event.key];
    if (typeof key !== "string") return;
    if (password && (event.ctrlKey || event.shiftKey)) {
      const shortcut = (event.ctrlKey ? "ctrl+" : "") + (event.shiftKey ? "shift+" : "") + key.toLowerCase();
      if (/^(?:ctrl\+(?:[acvxyzsf]|left|right|home|end|shift\+[cvz])|shift\+(?:left|right|up|down|home|end))$/.test(shortcut)) {
        event.preventDefault();
        input({op:"shortcut", key:shortcut});
        return;
      }
    }
    if (event.ctrlKey) return;
    event.preventDefault();
    input({op: "key", key});
  });
  stop.addEventListener("click", end);
  window.addEventListener("keydown", event => { if (event.key === "Escape") end(); });
  window.addEventListener("pagehide", end);
  document.addEventListener("visibilitychange", () => { if (document.hidden) end(); });
})();
