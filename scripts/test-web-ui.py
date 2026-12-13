#!/usr/bin/env python3
"""Offline UI regression checks. Run with Python Playwright, Chromium and Go."""
import os
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import expect, sync_playwright


ROOT = Path(__file__).resolve().parents[1]
ORIGIN = "http://127.0.0.1:19480"


def fixtures(directory, submitted=None):
    # All requests are intercepted. No server, credentials or live POSTs.
    def serve(route):
        req = route.request
        if submitted is not None and req.url == ORIGIN + "/account/action" and req.method == "POST":
            submitted.append(parse_qs(req.post_data or "", keep_blank_values=True))
            route.fulfill(status=200, content_type="text/plain", body="Fixture accepted")
            return
        if not req.url.startswith(ORIGIN + "/") or req.method != "GET":
            route.abort()
            return
        path = urlsplit(req.url).path
        if path == "/api/monetization/config":
            route.fulfill(json={})
            return
        name = path[1:] if path.startswith("/assets/") else (path[1:] or "home") + ".html"
        file = (directory / name).resolve()
        if file.is_relative_to(directory) and file.is_file():
            route.fulfill(path=file)
        else:
            route.fulfill(status=404)

    return serve


def check_guide(page):
    page.goto(ORIGIN + "/")
    expect(page.locator(':light([href="/connect"])')).to_have_count(1)
    expect(page.locator(':light([href="/account"])')).to_have_count(1)
    page.locator(':light([href="/connect"])').click()
    panel = page.locator(".connect-platform:visible")
    expect(panel).to_have_id("linux")
    windows = page.get_by_role("tab", name="Windows")
    windows.click()
    expect(panel).to_have_id("windows")
    expect(page.locator("#windows-install-command")).to_be_visible()
    windows.press("ArrowRight")
    expect(panel).to_have_id("android")
    page.go_back()
    expect(panel).to_have_id("windows")
    page.go_forward()
    expect(panel).to_have_id("android")
    page.locator(".connect-skip").click()
    expect(page.locator("#mcp-endpoint")).to_be_in_viewport()
    expect(panel).to_have_id("android")
    page.goto(ORIGIN + "/connect#windows-local-command")
    expect(page.locator("#windows-local-command")).to_be_visible()
    page.goto(ORIGIN + "/connect#linux")
    expect(panel).to_have_id("linux")


def check_copy(page):
    # Use a stub even on secure loopback: the user's clipboard is never touched.
    page.evaluate("""() => {
        Object.defineProperty(navigator, "clipboard", {value: {
            writeText: async text => { window.copied = text; }
        }});
        document.execCommand = () => false;
    }""")
    button = page.locator('[data-copy-target="install-command"]')
    button.click()
    button.click()
    expect(button).to_have_text("已复制")
    assert page.evaluate("window.copied") == page.locator("#install-command").text_content()
    expect(button).to_have_text("复制")
    button.click()
    toggle = page.locator("[data-language-menu-toggle]")
    toggle.click()
    page.keyboard.press("Home")
    expect(page.locator('[data-language-option="auto"]')).to_be_focused()
    page.keyboard.press("Escape")
    expect(page.locator("[data-language-menu]")).to_be_hidden()
    expect(toggle).to_be_focused()
    toggle.click()
    page.locator('[data-language-option="en-US"]').click()
    expect(button).to_have_text("Copy")
    page.evaluate("() => { navigator.clipboard.writeText = async () => { throw Error('denied'); }; }")
    button.click()
    expect(button).to_have_text("Copy manually")
    assert page.evaluate("getSelection().toString()") == page.locator("#install-command").text_content()
    expect(button).to_have_text("Copy")


def check_account(page):
    page.goto(ORIGIN + "/account")
    expect(page.locator("[data-account-connect]")).to_have_count(1)
    expect(page.locator('.nav [href="/account"]')).to_have_count(0)
    # Dispatch events only, not a real form submission.
    form = page.locator("form").first
    form.evaluate("""form => {
        const submitter = form.querySelector('button');
        window.submitTest = () => form.dispatchEvent(new SubmitEvent('submit',
            {submitter, bubbles: true, cancelable: true}));
        document.addEventListener('submit', event => event.preventDefault(), {once: true});
        window.submitTest();
    }""")
    expect(form.locator('button[aria-busy="true"]')).to_have_count(0)
    assert page.evaluate("[submitTest(), submitTest()]") == [True, False]
    page.evaluate("dispatchEvent(new PageTransitionEvent('pageshow', {persisted: true}))")
    expect(form.locator("button[aria-disabled]")).to_have_count(0)
    assert page.evaluate("submitTest()")


def check_devices(browser, directory, width, javascript=True):
    """Submit real native forms, but only to in-memory Playwright fixtures."""
    sent, errors = [], []
    context = browser.new_context(locale="zh-CN", java_script_enabled=javascript,
                                  viewport={"width": width, "height": 960})
    context.route("**/*", fixtures(directory, sent))
    page = context.new_page()
    page.set_default_timeout(5000)
    page.on("pageerror", lambda error: errors.append(error))

    def open_device(index=0):
        page.goto(ORIGIN + "/account")
        if javascript:
            expect(page.locator("md-icon-button").first).to_be_visible()
        card = page.locator(".owned-devices .device-actions").nth(index)
        card.locator(":scope > summary").click()
        expect(card.locator(".device-action-list")).to_be_visible()
        return card

    def assert_fits(card):
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        assert card.evaluate("""card => {
            const whole = card.getBoundingClientRect();
            const body = card.querySelector('.device-action-list').getBoundingClientRect();
            return body.width > whole.width * .93 &&
              [...card.querySelectorAll('input:not([type=hidden]), select, button, summary, .dialog-trigger')]
                .filter(node => node.getClientRects().length)
                .every(node => {
                  const rect = node.getBoundingClientRect();
                  return rect.left >= whole.left - 1 && rect.right <= whole.right + 1;
                });
        }""")

    def snapshot(name, locator):
        output = os.getenv("CWC_DEVICE_SHOTS_DIR")
        if output and javascript:
            out = Path(output)
            out.mkdir(parents=True, exist_ok=True)
            locator.screenshot(path=str(out / f"{name}-{width}.png"))

    def submit(form, action, expected):
        before = len(sent)
        form.locator('button[type="submit"]').click()
        page.wait_for_url(ORIGIN + "/account/action")
        assert len(sent) == before + 1, action
        payload = sent[-1]
        assert payload["action"] == [action]
        assert payload["target"] == ["id/" + "1" * 32]
        assert payload["csrf_token"] == ["preview-only-not-a-real-token"]
        for key, value in expected.items():
            assert payload[key] == value, (action, key)

    try:
        card = open_device()
        area = page.locator(".owned-devices")
        expect(area.locator(".device-workbench")).to_be_visible()
        assert urlsplit(area.locator(".device-workbench").get_attribute("href")).path == "/account/workbench"
        expect(card.locator(".device-risk-actions")).not_to_be_visible()
        expect(card.locator(".share-invite form")).not_to_be_visible()
        assert_fits(card)
        alias = card.locator(".device-profile form:has([name=action][value=set-device-alias])")
        if javascript:
            expect(card.locator(".device-mode button").first).to_have_text("应用")
            expect(card.locator(".device-toggle")).to_have_text("管理设备")
            assert card.locator(".device-editor").evaluate(
                "e => getComputedStyle(e).gridTemplateColumns.split(' ').length"
            ) == (2 if width > 900 else 1)
        snapshot("devices", area)
        alias.locator("input[name=value]").fill("demo-alias")
        submit(alias, "set-device-alias", {"value": ["demo-alias"]})

        card = open_device()
        mode = card.locator(".device-mode form").first
        mode.locator("select").select_option("exclusive")
        submit(mode, "set-device-control-mode", {"value": ["exclusive"]})

        card = open_device()
        if javascript:
            card.locator(".device-profile .dialog-trigger").click()
            rename = page.locator("dialog[open] form")
        else:
            rename = card.locator(".device-profile form:has([value=rename-device])")
        rename.locator("input[name=value]").fill("Desk One")
        submit(rename, "rename-device", {"value": ["Desk One"]})

        card = open_device()
        card.locator(".share-invite > summary").click()
        invite = card.locator(".device-invite-form")
        invite.locator("select").select_option("custom")
        invite.locator(".device-permissions > summary").click()
        assert_fits(card)
        snapshot("share", card)
        invite.locator("input[name=value]").fill("guest-demo")
        invite.locator("input[name=password]").fill("local-mock-only")
        submit(invite, "invite-device-share", {
            "permission_profile": ["custom"], "duration_hours": ["24"],
            "permission": ["file-read", "screen-read"], "value": ["guest-demo"],
        })

        card = open_device()
        card.locator(".device-risk > summary").click()
        expect(card.locator(".device-risk-actions")).to_be_visible()
        assert_fits(card)
        if javascript:
            card.locator(".device-risk .dialog-trigger").click()
            dialog = page.locator("dialog[open]")
            expect(dialog.locator('input[name="confirm"]')).to_have_attribute("required", "")
            dialog.locator("[data-dialog-cancel]").click()
            expect(dialog).not_to_be_visible()
        else:
            expect(card.locator('.device-risk input[name="confirm"]')).to_be_visible()
        assert len(sent) == 4, "opening or canceling a sensitive action submitted a form"
        long_name = open_device(1)
        long_name.locator(".device-metadata > summary").click()
        assert_fits(long_name)
        assert not errors, errors
    finally:
        context.close()


def main():
    with TemporaryDirectory() as tmp, sync_playwright() as pw:
        subprocess.run(["bash", "scripts/preview-ui.sh", "--export-only"], cwd=ROOT, check=True,
                       env={**os.environ, "CWC_UI_PREVIEW_DIR": tmp})
        browser = pw.chromium.launch(executable_path=shutil.which("chromium"))
        context = browser.new_context(locale="zh-CN")
        context.route("**/*", fixtures(Path(tmp).resolve()))
        page = context.new_page()
        errors = []
        page.on("pageerror", lambda error: errors.append(error))
        check_guide(page)
        check_copy(page)
        check_account(page)
        page.set_viewport_size({"width": 360, "height": 800})
        for path in ["/", "/connect#windows", "/account", "/account-empty", "/docs"]:
            page.goto(ORIGIN + path)
            expect(page.locator("md-icon-button").first).to_be_visible()
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), path
        assert not errors, errors
        plain = browser.new_page(java_script_enabled=False)
        plain.route("**/*", fixtures(Path(tmp).resolve()))
        plain.goto(ORIGIN + "/connect")
        expect(plain.locator(".connect-platform:visible")).to_have_count(4)
        plain.goto(ORIGIN + "/account-empty")
        expect(plain.locator('[href="/connect"]')).to_be_visible()
        for width in (1440, 390):
            check_devices(browser, Path(tmp).resolve(), width)
        check_devices(browser, Path(tmp).resolve(), 390, javascript=False)
        browser.close()
        print("PASS: guide, clipboard, forms, expanded devices at 1440/390, mobile layout and no-JS fallback")


if __name__ == "__main__":
    main()
