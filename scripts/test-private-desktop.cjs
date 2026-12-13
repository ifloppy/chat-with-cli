// Isolated fixture only. Real Chromium login and private owner actions;
// no external browser profile, desktop socket, or network routes.
"use strict";
const assert = require("node:assert/strict");
const { chromium } = require("/test-driver");
const [origin, mode] = process.argv.slice(2);
assert.match(origin, /^https:\/\/127\.0\.0\.1:\d+$/);
assert.equal(process.env.XDG_RUNTIME_DIR, "/run/test");
assert(!process.env.WAYLAND_DISPLAY && !process.env.DISPLAY);
const path = origin + "/account/private-desktop";

async function run() {
  const browser = await chromium.launch({
    executablePath: "/usr/lib/chromium/chromium", chromiumSandbox: true,
    args: ["--ignore-certificate-errors-spki-list=" + process.env.TEST_PIN],
    env: {HOME: "/home/test", PATH: "/usr/bin", LANG: "C.UTF-8", XDG_RUNTIME_DIR: "/run/test"}
  });
  const errors = [];
  try {
    async function context() {
      const viewport = mode === "logout" ? {width: 392, height: 900} : {width: 1440, height: 1200};
      const ctx = await browser.newContext({viewport, locale: "en-US"});
      await ctx.route("**/*", route => route.request().url().startsWith(origin + "/") ? route.continue() : route.abort());
      const page = await ctx.newPage();
      page.setDefaultTimeout(6000);
      page.on("pageerror", e => errors.push(e.message));
      return page;
    }
    const anon = await context();
    assert.equal((await anon.goto(path)).status(), 403);
    const guest = await context();
    await guest.context().addCookies([{ name:"cwc_session", value:process.env.GUEST, url:origin,
      httpOnly:true, secure:true, sameSite:"Strict" }]);
    assert.equal((await guest.goto(path)).status(), 403);
    async function login() {
      const p = await context();
      assert((await p.goto(origin + "/admin")).ok());
      await p.locator('input[name="username"]').fill("owner");
      await p.locator('input[name="password"]').fill(process.env.TEST_PASSWORD);
      await p.locator('form[action="/admin/login"] button').click();
      await p.locator('form[action="/admin/logout"]').waitFor({state:"attached"});
      return p;
    }
    const other = await login();
    const page = await login();
    const logoutCSRF = await page.locator('form[action="/admin/logout"] input[name="csrf_token"]').inputValue();
    assert((await page.goto(path)).ok());
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    const token = await page.locator("meta[name=csrf]").getAttribute("content");
    const start = page.locator("#start");
    const approval = {confirm:"yes",purpose:"current-desktop-v1",input:"yes",route:await start.getAttribute("data-route")};
    const post = (tab, action, fields, csrf = token) => tab.evaluate(async ({path, action, fields, csrf}) => {
      const result = await fetch(path + "/" + action, {method:"POST",
        headers:{"X-CWC-Owner-CSRF":csrf}, body:new URLSearchParams(fields)});
      return result.status;
    }, {path, action, fields, csrf});
    assert.equal(await post(anon, "approve", approval), 403);
    assert.equal(await post(guest, "approve", approval), 403);
    assert.equal(await post(other, "approve", approval), 403);
    assert.equal(await post(page, "approve", approval, "bad"), 403);
    assert.equal(await post(page, "approve", {...approval, purpose:"owner-shell-v1"}), 403);
    assert.equal(await post(page, "approve", {...approval, method:"other"}), 403);
    const screen = page.locator("#screen");
    assert(await screen.isHidden());
    const approved = page.waitForResponse(r => r.url().endsWith("/approve"));
    await start.click();
    if (mode === "deny" || mode === "portal-denied") {
      assert.equal((await approved).status(), 403);
      await page.getByText("未获得设备授权", {exact:true}).waitFor();
    } else {
      assert.equal((await approved).status(), 204);
      await screen.waitFor({state:"visible"});
      const [width,height,red,green,blue] = await screen.evaluate(el =>
        [el.width,el.height,...el.getContext("2d").getImageData(32,32,1,1).data]);
      assert.equal(width,1280);
      assert.equal(height,800);
      assert(blue > 200 && red < 35 && green < 35);
      assert.equal(await post(other,"frame",{}),403);
      assert.equal(await post(guest,"stop",{}),403);
      assert.equal(await post(page,"approve",approval),403);
      assert.equal(await post(page,"input",{op:"key",key:"x",frame:"unseen"}),403);
      assert.equal(await post(page,"input",{op:"other",method:"not-supported"}),403);
      const clicked=page.waitForResponse(r=>r.url().endsWith("/input"));
      await screen.click();
      assert.equal((await clicked).status(),204);
      const typed=page.waitForResponse(r=>r.url().endsWith("/input"));
      await page.keyboard.press("a");
      assert.equal((await typed).status(),204);
      if (mode === "logout") {
        const ok = await page.evaluate(async csrf => (await fetch("/admin/logout", {
          method:"POST", body:new URLSearchParams({csrf_token:csrf})})).ok, logoutCSRF);
        assert(ok);
      } else {
        const stopped=page.waitForResponse(r=>r.url().endsWith("/stop"));
        await page.locator("#stop").click();
        assert.equal((await stopped).status(),204);
      }
      await page.getByText("已结束控制", {exact:true}).waitFor();
    }
    assert(await screen.isHidden());
    assert.equal(await screen.evaluate(el=>el.width),0);
    assert.equal(await post(page,"frame",{}),403);
    assert.deepEqual(errors,[]);
  } finally { await browser.close(); }
}
run().catch(e=>{ console.error(e.stack);process.exitCode=1; });
