// Only mounted by test-current-desktop.sh inside the disposable namespace.
"use strict";
const assert = require("node:assert/strict");
const { chromium } = require("/test-driver");
const [origin, mode] = process.argv.slice(2);
assert.match(origin, /^http:\/\/127\.0\.0\.1:\d+$/);
assert.equal(process.env.CWC_CURRENT_DESKTOP_BROWSER, "1");
assert.equal(process.env.XDG_RUNTIME_DIR, "/run/test");
assert(!process.env.WAYLAND_DISPLAY && !process.env.DISPLAY);

async function run() {
  const browser = await chromium.launch({
    executablePath: "/usr/lib/chromium/chromium",
    chromiumSandbox: true,
    timeout: 8000,
    env: {HOME: "/home/test", PATH: "/usr/bin", LANG: "C.UTF-8", XDG_RUNTIME_DIR: "/run/test"}
  });
  try {
    // Both scaled and native views have integer CSS centers, permitting an
    // exact logical-coordinate assertion on the receiving Portal.
    const viewport = mode === "revoke" ? {width: 392, height: 900} :
      mode === "kill-switch" ? {width: 1064, height: 1000} : {width: 1440, height: 1200};
    const owner = await browser.newContext({viewport});
    await owner.addCookies([{ name: "fixture_owner", value: process.env.FIXTURE_SESSION,
      httpOnly: true, sameSite: "Strict", url: origin }]);
    const page = await owner.newPage();
    page.setDefaultTimeout(7500);
    const errors = [];
    page.on("pageerror", e => errors.push(e.message));
    assert((await page.goto(origin + "/current")).ok());
    const csrf = await page.locator("meta[name=csrf]").getAttribute("content");
    const headers = {Origin: origin, "X-CWC-CSRF": csrf};
    const confirm = {confirm: "current-screen-and-input"};
    async function denied(context, path, form, h = headers) {
      const response = await context.request.post(origin + "/current/" + path, {form, headers: h});
      assert.equal(response.status(), 403, path);
    }
    const other = await browser.newContext();
    await denied(other, "open", confirm);
    await other.addCookies([{ name: "fixture_owner", value: "different-browser", httpOnly: true,
      sameSite: "Strict", url: origin }]);
    await denied(other, "open", confirm);
    await denied(owner, "open", confirm, {...headers, Origin: "https://other.invalid"});
    await denied(owner, "open", confirm, {Origin: origin});
    await denied(owner, "open", {});
    await denied(owner, "open", {...confirm, method: "anything"});
    await denied(owner, "frame", {});
    const screen = page.locator("#screen");
    assert(await screen.isHidden());
    await page.locator("#start").click();
    if (mode !== "decline") {
      await screen.waitFor({state: "visible"});
      const [width, height, red, green, blue] = await screen.evaluate(el =>
        [el.width, el.height, ...el.getContext("2d").getImageData(32,32,1,1).data]);
      assert.equal(width, 1280);
      assert.equal(height, 800);
      assert(blue > 200 && red < 35 && green < 35, "wrong selected monitor");
      await denied(other, "frame", {});
      await denied(other, "stop", {});
      await denied(owner, "open", confirm);
      await denied(owner, "input", {op: "key", key: "a", frame: "invalid"});
      await denied(owner, "input", {op: "other", body: "{}"});
      const clicked = page.waitForResponse(r => r.url().endsWith("/input"));
      await screen.click();
      assert.equal((await clicked).status(), 204);
      const typed = mode === "stop" ? page.waitForResponse(r => r.url().endsWith("/input")) : null;
      await page.keyboard.press("a");
      if (mode === "stop") {
        assert.equal((await typed).status(), 204);
        const stopped = page.waitForResponse(r => r.url().endsWith("/stop"));
        await page.locator("#stop").click();
        assert.equal((await stopped).status(), 204);
      }
    }
    await page.getByText(mode === "decline" ? "未获得设备授权" : "已结束控制", {exact: true}).waitFor();
    assert(await screen.isHidden());
    assert.equal(await screen.evaluate(el => el.width), 0);
    await denied(owner, "frame", {});
    await denied(owner, "open", confirm);
    assert.deepEqual(errors, []);
  } finally {
    await browser.close();
  }
}
run().catch(e => { console.error(e.message); process.exitCode = 1; });
