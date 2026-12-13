#!/usr/bin/env python3
"""Real Chromium form navigation against the isolated Go test fixture only."""
import os
import shutil
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright


def main():
    origin = os.environ["CWC_WORKBENCH_TEST_ORIGIN"]
    target = urlsplit(origin)
    assert target.scheme == "https" and target.hostname == "127.0.0.1" and target.port
    assert target.path == "" and not target.username
    page_url = origin + "/account/workbench"
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=shutil.which("chromium"))
        try:
            def session(role, width, language):
                ctx = browser.new_context(ignore_https_errors=True, locale=language,
                                          viewport={"width": width, "height": 900})
                # Refuse any traffic outside this TLS loopback fixture.
                ctx.route("**/*", lambda route: route.continue_() if route.request.url.startswith(origin + "/") else route.abort())
                ctx.add_cookies([{
                    "name": os.environ["CWC_WORKBENCH_TEST_COOKIE"],
                    "value": os.environ["CWC_WORKBENCH_TEST_" + role],
                    "url": origin,
                    "secure": True,
                    "httpOnly": True,
                    "sameSite": "Strict",
                }])
                tab = ctx.new_page()
                tab.set_default_timeout(7000)
                assert tab.goto(origin + "/account?lang=" + language).ok
                link = tab.locator(".page-header-actions [data-account-workbench]")
                localized = language == "zh-CN"
                title = "远程管理 / PTY" if localized else "Remote workbench"
                expect(link).to_have_text(title)
                expect(link).to_be_in_viewport()
                # The primary link is upgraded to a Material custom element.
                # It and the native device link must both follow language changes.
                for code in (("en-US" if localized else "zh-CN"), language):
                    tab.locator("[data-language-menu-toggle]").first.click()
                    tab.locator('[data-language-option="' + code + '"]:visible').click()
                    label = "远程管理 / PTY" if code == "zh-CN" else "Remote workbench"
                    entries = tab.locator("[data-account-workbench]")
                    expect(entries).to_have_count(2)
                    for entry in entries.all():
                        expect(entry).to_have_text(label)
                        expect(entry).to_have_attribute("href", "/account/workbench?lang=" + code)
                link.click()
                expect(tab.get_by_role("heading", level=1)).to_have_text(title)
                expect(tab.locator(".wb-feature")).to_have_count(2)
                expect(tab.locator(".wb-feature").first).to_be_in_viewport()
                expect(tab.locator(".wb-feature").last).to_be_in_viewport()
                assert tab.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
                assert not tab.locator("script").count()
                return tab

            owner = session("OWNER", 1440, "en-US")
            guest = session("GUEST", 390, "zh-CN")
            expect(owner.locator('[data-workbench-state="legacy"]').first).to_contain_text("Not enrolled")
            expect(guest.get_by_role("heading", name="终端（PTY）")).to_be_visible()
            expect(guest.get_by_role("heading", name="独立桌面")).to_be_visible()
            target_name = os.environ["CWC_WORKBENCH_TEST_TARGET"]
            expect(owner.locator('[data-workbench-state="legacy"]')).to_have_count(1)
            panel = owner.locator("section").filter(has=owner.get_by_role("heading", name="Disposable workbench", exact=True))
            expect(panel).to_have_count(1)
            recipient = panel.get_by_role("combobox", name="Recipient")
            expect(recipient.locator("option")).to_have_text(["This account", target_name])
            expect(recipient.locator("option:checked")).to_have_text("This account")
            recipient.select_option(label=target_name)
            assert not panel.locator("form").evaluate("form => form.checkValidity()")
            expect(panel.get_by_role("checkbox", name="Dedicated desktop")).to_be_disabled()
            panel.get_by_role("checkbox", name="Terminal").check()
            with owner.expect_response(lambda r: r.request.method == "POST") as issued:
                panel.get_by_role("button", name="Issue invitation").click()
            assert issued.value.status == 303, "Owner form failed"
            guest.reload()
            with guest.expect_response(lambda r: r.request.method == "POST") as accepted:
                guest.get_by_role("button", name="在此浏览器接受").click()
            assert accepted.value.status == 303, "Guest form failed"
            expect(guest.get_by_role("button", name="打开终端（PTY）")).to_be_visible()
            assert guest.url == page_url + "?lang=zh-CN"
            assert guest.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
            owner.reload()
            with owner.expect_response(lambda r: r.request.method == "POST") as revoked:
                owner.get_by_role("button", name="Revoke workbench access").click()
            assert revoked.value.status == 303, "Owner revoke form failed"
            guest.reload()
            expect(guest.get_by_role("button", name="打开终端（PTY）")).to_have_count(0)
            print("Chromium: 1440/390 account entry, translated native forms, owner issue, guest accept, owner revoke passed (loopback fixture).")
        finally:
            browser.close()


if __name__ == "__main__":
    main()
