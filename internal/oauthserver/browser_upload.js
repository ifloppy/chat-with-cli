(() => {
  "use strict";
  const form = document.querySelector("[data-cwc-upload]");
  if (!form) return;
  const inp = form.querySelector('input[type="file"]');
  const submit = form.querySelector("[data-upload-start]");
  const stop = form.querySelector("[data-upload-cancel]");
  const area = form.querySelector("[data-upload-drop]");
  const progress = form.querySelector("progress");
  const status = form.querySelector("[data-upload-status]");
  const zh = document.documentElement.lang === "zh-CN";
  const tr = (en, cn) => zh ? cn : en;
  const maxBytes = Number(form.dataset.max);
  const bytes = n => n >= 1048576 ? (n / 1048576).toFixed(2) + " MiB" : n >= 1024 ? (n / 1024).toFixed(1) + " KiB" : n + " B";
  let selected, controller, uploadId = "", committing = false;
  function show(message) { status.textContent = message; }
  function choose(file) {
    selected = null;
    submit.disabled = true;
    progress.value = 0;
    if (!file) return;
    if (file.size > maxBytes) { show(tr("This file exceeds the 32 MiB upload limit.", "单个文件不能超过 32 MiB。")); return; }
    selected = file;
    submit.disabled = false;
    show(file.name + " (" + bytes(file.size) + ")");
  }
  inp.addEventListener("change", () => choose(inp.files[0]));
  area.addEventListener("dragover", event => event.preventDefault());
  area.addEventListener("drop", event => {
    event.preventDefault();
    if (controller) return;
    const files = event.dataTransfer.files;
    if (Array.from(event.dataTransfer.items || []).some(item => item.webkitGetAsEntry?.()?.isDirectory)) {
      choose(null); show(tr("Folders are not supported here.", "这里暂不支持上传文件夹。")); return;
    }
    if (files.length === 1) { choose(files[0]); }
    else if (files.length > 1) { choose(null); show(tr("Choose one file at a time.", "每次只能选择一个文件。")); }
  });
  async function request(phase, body, offset, signal, keepalive = false) {
    const headers = {"X-CWC-CSRF-Token": form.dataset.csrf, "X-CWC-Upload-Phase": phase};
    if (uploadId) headers["X-CWC-Upload-ID"] = uploadId;
    if (phase === "begin") headers["Content-Type"] = "application/json";
    if (phase === "chunk") {
      headers["Content-Type"] = "application/octet-stream";
      headers["X-CWC-Upload-Offset"] = String(offset);
    }
    const response = await fetch(form.dataset.url, {method: "POST", headers, body, signal, keepalive,
      mode: "same-origin", credentials: "same-origin", cache: "no-store", referrerPolicy: "same-origin"});
    const result = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(result.error || (response.status === 429 ? "busy" : "failed"));
    return result;
  }
  function cancelOutstanding() {
    if (uploadId) void request("cancel", null, 0, undefined, true).catch(() => {});
  }
  stop.addEventListener("click", () => {
    if (!controller || committing) return;
    controller.abort();
    cancelOutstanding();
  });
  form.addEventListener("submit", async event => {
    event.preventDefault();
    if (!selected || controller) return;
    const file = selected;
    controller = new AbortController();
    const signal = controller.signal;
    let offset = 0;
    const started = performance.now();
    inp.disabled = submit.disabled = true;
    stop.disabled = false;
    progress.value = 0;
    show(tr("Opening a temporary upload on the device…", "正在设备上开启临时上传…"));
    try {
      const first = await request("begin", JSON.stringify({root: Number(form.dataset.root), path: form.dataset.dir,
        name: file.name, size: file.size}), 0, signal);
      uploadId = first.upload_id;
      const size = first.chunk_bytes;
      if (!/^[0-9a-f]{32}$/.test(uploadId) || !Number.isInteger(size) || size <= 0 || size > 262144) throw new Error("failed");
      while (offset < file.size) {
        const end = Math.min(file.size, offset + size);
        const result = await request("chunk", file.slice(offset, end), offset, signal);
        if (result.accepted !== end) throw new Error("failed");
        offset = end;
        progress.value = offset / file.size;
        const speed = bytes(offset / Math.max(0.1, (performance.now() - started) / 1000)) + "/s";
        show(bytes(offset) + " / " + bytes(file.size) + " · " + speed);
      }
      committing = true;
      stop.disabled = true;
      show(tr("Verifying and saving on the device…", "正在校验并保存到设备…"));
      const result = await request("commit", null, 0, signal);
      if (!result.committed || result.accepted !== file.size || !/^[0-9a-f]{64}$/.test(result.sha256)) throw new Error("unconfirmed");
      progress.value = 1;
      show(tr("Uploaded: ", "上传成功：") + file.name + " · SHA-256 " + result.sha256);
    } catch (error) {
      if (!committing) cancelOutstanding();
      if (signal.aborted) show(tr("Upload cancelled.", "已取消上传。"));
      else if (error.message === "conflict") show(tr("A file with that name already exists. Nothing was overwritten.", "已有同名文件，未覆盖。"));
      else if (error.message === "storage") show(tr("This device directory does not support safe temporary upload.", "该设备目录不支持安全的临时上传。"));
      else if (error.message === "quota") show(tr("This device's Relay traffic quota is unavailable. Try again after checking the quota.", "设备的 Relay 流量额度不可用，请检查额度后重试。"));
      else if (error.message === "busy") show(tr("Uploads are busy. Wait before trying again.", "上传较忙，请稍后重试。"));
      else if (error.message === "revoked") show(tr("Access expired or was revoked. Refresh the folder before trying again.", "权限过期或已撤销，请刷新目录后再试。"));
      else if (committing || error.message === "unconfirmed") show(tr("Could not confirm the save. Refresh the folder before retrying.", "保存结果未确认，请先刷新目录，不要直接重试。"));
      else show(tr("Upload failed. You can try the file again.", "上传失败，可以重新选择文件重试。"));
    } finally {
      committing = false;
      uploadId = "";
      controller = null;
      inp.disabled = false;
      stop.disabled = true;
      submit.disabled = !selected;
    }
  });
})();
