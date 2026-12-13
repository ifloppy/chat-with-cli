#!/usr/bin/env python3
"""The browser and dedicated desktop are disposable, never the active seat."""
import os
import shutil
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright


relay = os.environ["CWC_TEST_RELAY"]
url = urlsplit(relay)
assert url.hostname == "127.0.0.1" and url.port and url.scheme == "http"

with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=shutil.which("chromium"))
    try:
        def session(role):
            ctx = browser.new_context(locale="en-US")
            ctx.route("**/*", lambda route: route.continue_()
                      if route.request.url.startswith(relay + "/") else route.abort())
            ctx.add_cookies([{
                "name": os.environ["CWC_TEST_COOKIE"],
                "value": os.environ["CWC_TEST_" + role],
                "url": relay,
                "httpOnly": True,
                "sameSite": "Strict",
            }])
            page = ctx.new_page()
            page.set_default_timeout(10000)
            assert page.goto(relay + "/account/workbench").ok
            return page

        guest, owner = session("GUEST"), session("OWNER")
        guest.get_by_role("button", name="Open Dedicated desktop").click()
        screen = guest.locator("#screen")
        guest.wait_for_function("document.querySelector('#screen')?.naturalWidth===960")
        calc = guest.get_by_role("button", name="KCalc")
        calc.click()
        expect(calc).to_have_attribute("aria-pressed", "true")
        screen.click(position={"x": 180, "y": 45})
        before = screen.get_attribute("src")
        screen.press("2")
        guest.wait_for_function("src => document.querySelector('#screen').src !== src", arg=before)
        write = guest.get_by_role("button", name="KWrite")
        write.click()
        expect(write).to_have_attribute("aria-pressed", "true")
        owner.get_by_role("button", name="Revoke workbench access").click()
        expect(screen).not_to_be_visible()
        expect(guest.get_by_role("status")).to_contain_text("Session ended")
        print("Chromium: invited private KWrite/KCalc switch, click, typing, live frames and revocation passed.")
    finally:
        browser.close()
