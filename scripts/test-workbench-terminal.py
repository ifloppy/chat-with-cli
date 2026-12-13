"""Loopback only: a real isolated Linux PTY, a signed test Agent, two browser sessions."""
import os
import shutil
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright


relay = os.environ["CWC_TEST_RELAY"]
target = urlsplit(relay)
assert target.scheme == "http" and target.hostname == "127.0.0.1" and target.port
assert not target.path and not target.username
url = relay + "/account/workbench"

with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=shutil.which("chromium"))
    try:
        def session(role):
            ctx = browser.new_context(locale="en-US")
            ctx.route("**/*", lambda r: r.continue_() if r.request.url.startswith(relay + "/") else r.abort())
            ctx.add_cookies([{
                "name": os.environ["CWC_TEST_COOKIE"], "value": os.environ["CWC_TEST_" + role],
                "url": relay, "httpOnly": True, "sameSite": "Strict",
            }])
            page = ctx.new_page()
            page.set_default_timeout(6000)
            assert page.goto(url).ok
            return page

        guest, owner = session("GUEST"), session("OWNER")
        line = guest.get_by_role("textbox", name="Command")
        screen = guest.locator("#screen")

        def start():
            guest.get_by_role("button", name="Open Terminal").click()
            expect(guest.locator("#state")).to_have_text("Connected")
            expect(screen).to_contain_text("cwc$ ")

        def send(command):
            line.fill(command)
            line.press("Enter")
            expect(line).to_have_value("")

        start()
        # Visiting the account and opening the workbench in another tab must
        # not invalidate the original browser's in-flight PTY poll or write.
        other_tab = guest.context.new_page()
        for path in ("/account", "/account/workbench"):
            assert other_tab.goto(relay + path).ok
            marker = "account" if path == "/account" else "workbench"
            send("echo " + marker + "'-'tabs")
            expect(screen).to_contain_text(marker + "-tabs")
        other_tab.close()
        send("printf '%s%s\\n' browser -reply")
        expect(screen).to_contain_text("browser-reply")
        send("echo proof > test-marker; cat test-marker")
        expect(screen).to_contain_text("\nproof\n")
        old_size = guest.locator("#size").inner_text()
        guest.set_viewport_size({"width": 580, "height": 720})
        expect(guest.locator("#size")).not_to_have_text(old_size)
        cols, rows = guest.locator("#size").inner_text().split(" × ")
        send("stty size")
        expect(screen).to_contain_text(rows + " " + cols)
        send("sleep 30")
        guest.get_by_role("button", name="Ctrl+C").click()
        send("echo resumed'-'prompt")
        expect(screen).to_contain_text("resumed-prompt")
        previous = guest.locator("#session").get_attribute("data-id")
        guest.get_by_role("button", name="Stop terminal").click()
        expect(guest.locator("#state")).to_have_text("Stopped")
        assert guest.goto(url).ok
        start()
        assert previous != guest.locator("#session").get_attribute("data-id")
        send("[ ! -e test-marker ] && echo clean'-'scratch")
        expect(screen).to_contain_text("clean-scratch")
        send("sleep 30 &")
        owner.get_by_role("button", name="Revoke workbench access").click()
        expect(guest.locator("#state")).to_contain_text("Session ended")
        expect(line).to_be_disabled()
        assert guest.goto(url).ok
        expect(guest.get_by_role("button", name="Open Terminal")).to_have_count(0)
        print("Chromium: real guest PTY, account and workbench tabs, output, resize, interrupt, stop, fresh scratch and owner revocation passed.")
    finally:
        browser.close()
