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
            def session(role):
                ctx = browser.new_context(ignore_https_errors=True)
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
                assert tab.goto(page_url).ok
                return tab

            owner = session("OWNER")
            guest = session("GUEST")
            target_name = os.environ["CWC_WORKBENCH_TEST_TARGET"]
            panel = owner.locator("section").filter(has=owner.get_by_role("heading", name="Disposable workbench · " + target_name))
            panel.get_by_role("checkbox", name="Terminal").check()
            with owner.expect_response(lambda r: r.request.method == "POST") as issued:
                panel.get_by_role("button", name="Issue invitation").click()
            assert issued.value.status == 303, "Owner form failed"
            guest.reload()
            with guest.expect_response(lambda r: r.request.method == "POST") as accepted:
                guest.get_by_role("button", name="Accept these features").click()
            assert accepted.value.status == 303, "Guest form failed"
            expect(guest.get_by_role("button", name="Open Terminal")).to_be_visible()
            owner.reload()
            with owner.expect_response(lambda r: r.request.method == "POST") as revoked:
                owner.get_by_role("button", name="Revoke workbench access").click()
            assert revoked.value.status == 303, "Owner revoke form failed"
            guest.reload()
            expect(guest.get_by_role("button", name="Open Terminal")).to_have_count(0)
            print("Chromium: owner issue, guest accept, owner revoke passed (loopback fixture).")
        finally:
            browser.close()


if __name__ == "__main__":
    main()
