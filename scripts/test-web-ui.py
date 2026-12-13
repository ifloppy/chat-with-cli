#!/usr/bin/env python3
"""Offline UI regression checks. Run with Python Playwright, Chromium and Go."""
import os
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright


ROOT = Path(__file__).resolve().parents[1]
ORIGIN = "http://127.0.0.1:19480"


def fixtures(directory):
    # All requests are intercepted. No server, credentials or live POSTs.
    def serve(route):
        req = route.request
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
        browser.close()
        print("PASS: guide, clipboard, forms, mobile layout and no-JS fallback")


if __name__ == "__main__":
    main()
