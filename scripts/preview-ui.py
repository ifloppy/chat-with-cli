#!/usr/bin/env python3
"""Read-only, loopback-only server for exported CWC UI fixtures."""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
from urllib.parse import parse_qs, urlsplit

TOOLBAR = """<aside id="cwc-preview-bar" aria-label="本地界面预览">
<div class="cwc-preview-brand"><strong>LOCAL MOCK</strong><span>示例数据 · 操作不生效</span></div>
<nav aria-label="预览页面"><a href="/">首页</a><a href="/account">我的账户</a><a href="/admin?section=devices">设备管理</a><a href="/connect">接入指南</a><a href="/oauth/authorize">授权</a><a href="/account?state=empty">空状态</a></nav>
<form id="cwc-preview-options"><label><span class="cwc-preview-visually-hidden">预览主题</span><select name="theme" aria-label="预览主题"><option value="light">浅色</option><option value="dark">深色</option><option value="auto">跟随系统</option></select></label><label><span class="cwc-preview-visually-hidden">预览语言</span><select name="lang" aria-label="预览语言"><option value="zh-CN">中文</option><option value="en-US">English</option></select></label></form>
</aside><div id="cwc-preview-toast" role="status" hidden></div>"""

CSS = """
#cwc-preview-bar { position:relative; z-index:40; display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:10px 24px; padding:9px max(16px, calc((100vw - 1200px)/2)); border:0; border-bottom:1px solid var(--md-outline-variant,#d8d6dd); background:var(--md-surface-container,#f1eff5); color:var(--md-on-surface,#25232b); font:12px/1.4 system-ui,sans-serif; }
#cwc-preview-bar .cwc-preview-brand {display:flex; align-items:center; gap:12px; white-space:nowrap;}
#cwc-preview-bar .cwc-preview-brand strong {font-size:10px; letter-spacing:.12em; color:var(--md-primary,#6750a4);}
#cwc-preview-bar .cwc-preview-brand span {color:var(--md-on-surface-variant,#625e69);}
#cwc-preview-bar nav {display:flex; gap:3px; flex-wrap:wrap; align-items:center;}
#cwc-preview-bar nav a {padding:5px 8px; border:0; border-radius:6px; color:inherit; text-decoration:none; white-space:nowrap; font-size:12px; font-weight:500; line-height:1.4;}
#cwc-preview-bar nav a:hover, #cwc-preview-bar nav a[aria-current] {background:var(--md-primary-container,#eaddff);color:var(--md-on-primary-container,#321c54);}
#cwc-preview-bar form {display:flex;gap:6px;align-items:center;margin:0;padding:0;border:0;background:transparent;}
#cwc-preview-bar label {margin:0;padding:0;display:block;}
#cwc-preview-bar select {font:12px/1.4 system-ui,sans-serif;min-height:28px;height:28px;width:auto;max-width:116px;padding:3px 23px 3px 8px;border:1px solid var(--md-outline-variant,#d8d6dd);border-radius:6px;background:var(--md-surface,#fff);color:inherit;}
#cwc-preview-toast {position:fixed;z-index:10000;bottom:24px;left:50%;transform:translateX(-50%);max-width:calc(100vw - 32px);width:max-content;padding:12px 18px;border-radius:12px;background:var(--md-on-surface,#26232d);color:var(--md-surface,#fff);box-shadow:0 6px 24px #0002;font:14px/1.5 system-ui,sans-serif;}
#cwc-preview-toast[hidden] {display:none;}
.cwc-preview-visually-hidden {position:absolute;width:1px;height:1px;padding:0;overflow:hidden;clip-path:inset(50%);white-space:nowrap;}
@media (max-width:620px) { #cwc-preview-bar {gap:8px;padding:10px 16px;} #cwc-preview-bar nav {order:3;flex:1 0 100%;gap:2px;flex-wrap:nowrap;overflow-x:auto;} #cwc-preview-bar nav a {padding:5px 7px;} #cwc-preview-bar .cwc-preview-brand {gap:8px;} #cwc-preview-bar .cwc-preview-brand span {font-size:10px;} }
"""

JS = """
(() => {
  "use strict";
  const root = document.documentElement;
  const query = new URLSearchParams(location.search);
  const get = (key, fallback) => { try { return localStorage.getItem(key) || fallback; } catch (_) { return fallback; } };
  const set = (key, value) => { try { localStorage.setItem(key, value); } catch (_) {} };
  const theme = query.get("theme") || get("cwc-theme", "light");
  const lang = query.get("lang") || get("cwc-locale", "zh-CN");
  set("cwc-theme", theme); set("cwc-locale", lang);
  if (theme === "light" || theme === "dark") root.dataset.theme = theme; else delete root.dataset.theme;
  root.dataset.locale = lang;
  const options = document.getElementById("cwc-preview-options");
  options.elements.theme.value = theme;
  options.elements.lang.value = lang;
  options.addEventListener("change", () => {
    const next = new URL(location.href);
    next.searchParams.set("theme", options.elements.theme.value);
    next.searchParams.set("lang", options.elements.lang.value);
    location.href = next.href;
  });
  document.querySelectorAll("#cwc-preview-bar nav a").forEach(a => {
    const target = new URL(a.href);
    if (target.pathname === location.pathname && (target.searchParams.get("state") || "") === (query.get("state") || "")) a.setAttribute("aria-current", "page");
  });
  let timer;
  const toast = message => {
    const el = document.getElementById("cwc-preview-toast");
    el.textContent = message;
    el.hidden = false;
    clearTimeout(timer);
    timer = setTimeout(() => { el.hidden = true; }, 4000);
  };
  document.addEventListener("submit", event => {
    const form = event.target;
    if (form.method.toLowerCase() === "get" && new URL(form.action, location.href).pathname === "/admin") {
      event.preventDefault();
      toast("这是静态预览，筛选不会查询真实设备。可通过上方标签切换示例页面。");
      return;
    }
    event.preventDefault();
    event.stopImmediatePropagation();
    toast("本地 Mock：已演示此操作，未提交或修改任何账户与设备。");
  }, true);
  document.addEventListener("click", event => {
    const anchor = event.composedPath().find(node => node instanceof Element && node.hasAttribute("href"));
    if (!anchor) return;
    const url = new URL(anchor.getAttribute("href"), location.href);
    const allowed = ["/", "/account", "/account/login", "/admin", "/admin/reauth", "/docs", "/connect", "/oauth/authorize"];
    if (url.origin !== location.origin || !allowed.includes(url.pathname) || anchor.hasAttribute("download")) {
      event.preventDefault();
      event.stopImmediatePropagation();
      toast("本地 Mock：此链接不会连接真实服务或下载安装文件。");
    }
  }, true);
})();
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", required=True, type=Path)
    parser.add_argument("--port", type=int, default=19480)
    args = parser.parse_args()
    directory = args.directory.resolve()
    if not (directory / "preview-manifest.txt").is_file():
        parser.error("directory is not a generated UI preview (run the exporter first)")

    class PreviewHandler(BaseHTTPRequestHandler):
        def send_bytes(self, content, content_type, status=200):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(content)

        def do_HEAD(self):
            self.do_GET()

        def do_GET(self):
            parsed = urlsplit(self.path)
            query = parse_qs(parsed.query)
            if parsed.path == "/__preview/preview.css":
                return self.send_bytes(CSS.encode(), "text/css; charset=utf-8")
            if parsed.path == "/__preview/preview.js":
                return self.send_bytes(JS.encode(), "application/javascript; charset=utf-8")
            if parsed.path == "/api/monetization/config":
                return self.send_bytes(json.dumps({"adsense": {"enabled": False}, "admob": {"enabled": False}, "usage_unlock": {"enabled": False}}).encode(), "application/json")
            if parsed.path == "/favicon.ico":
                return self.send_bytes(b"", "image/x-icon", 204)
            assets = {"app.css": "text/css", "app.js": "application/javascript", "material-web.js": "application/javascript"}
            if parsed.path.startswith("/assets/") and parsed.path[8:] in assets:
                asset = parsed.path[8:]
                return self.send_bytes((directory / "assets" / asset).read_bytes(), assets[asset] + "; charset=utf-8")
            pages = {"/": "home", "/account": "account", "/account/login": "login", "/admin/reauth": "login", "/docs": "docs", "/connect": "connect", "/oauth/authorize": "oauth"}
            page = pages.get(parsed.path)
            if parsed.path == "/account" and query.get("state") == ["empty"]:
                page = "account-empty"
            if parsed.path == "/admin":
                section = query.get("section", ["overview"])[0]
                if section not in {"overview", "devices", "users", "shares", "sessions", "clients", "tokens", "quotas", "invites", "codes", "events"}:
                    section = "overview"
                page = "admin-" + section
            if page is None:
                return self.send_error(404, "This route is not included in the static UI preview")
            html = (directory / (page + ".html")).read_text()
            html = html.replace("<head>", '<head><link rel="stylesheet" href="/__preview/preview.css"><script src="/__preview/preview.js" defer></script>', 1)
            html = re.sub(r"(<body\b[^>]*>)", lambda m: m.group(1) + TOOLBAR, html, count=1)
            self.send_bytes(html.encode(), "text/html; charset=utf-8")

        def do_POST(self):
            self.send_error(405, "This static UI preview never accepts form submissions")

    print(f"CWC local mock: http://127.0.0.1:{args.port}/", flush=True)
    print(f"Fixture files: {directory}", flush=True)
    with ThreadingHTTPServer(("127.0.0.1", args.port), PreviewHandler) as server:
        server.serve_forever()


if __name__ == "__main__":
    main()
