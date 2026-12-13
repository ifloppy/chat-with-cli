"""Synthetic owner on a test-only loopback TLS controller, never a real Relay."""
import os
import shutil
import sys
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright


url = os.environ["CWC_TEST_PRIVATE_URL"]
target = urlsplit(url)
assert target.scheme == "https" and target.hostname == "127.0.0.1" and target.port
assert not target.path and not target.username
prefix = url + "/account/workbench/terminal/"


def device(action, ack):
    # stdin/stdout are local test-driver pipes, never available to the page.
    print(action, flush=True)
    assert sys.stdin.readline().strip() == ack


with sync_playwright() as pw:
    browser = pw.chromium.launch(
        executable_path=shutil.which("chromium"),
        args=["--ignore-certificate-errors-spki-list=" + os.environ["CWC_TEST_PRIVATE_PIN"]],
    )
    try:
        def context(cookie=None):
            ctx = browser.new_context(locale="en-US")
            ctx.route("**/*", lambda route: route.continue_()
                      if route.request.url.startswith(url + "/") else route.abort())
            if cookie:
                ctx.add_cookies([{
                    "name": "__Host-cwc-fixture", "value": cookie, "url": url + "/",
                    "secure": True, "httpOnly": True, "sameSite": "Strict",
                }])
            return ctx

        anonymous = context()
        guest = context("not-the-owner")
        owner = context(os.environ["CWC_TEST_PRIVATE_OWNER"])
        assert anonymous.request.get(url).status == 403
        assert guest.request.get(url).status == 403
        page = owner.new_page()
        page.set_default_timeout(7000)
        errors = []
        page.on("pageerror", lambda exc: errors.append(str(exc)))
        page.add_init_script("""window.violations = [];
            document.addEventListener('securitypolicyviolation', event =>
              window.violations.push(event.effectiveDirective));""")
        assert page.goto(url).ok
        form = page.locator("form").evaluate("el => Object.fromEntries(new FormData(el))")

        def denied(ctx, op="open", origin=url, **fields):
            response = ctx.request.post(prefix + op, form={**form, **fields},
                                        headers={"Origin": origin})
            assert response.status == 403, (op, response.status)

        # Possessing all form fields is not a local device opt-in.
        denied(owner)
        device("allow", "enabled")
        denied(anonymous)
        denied(guest)
        denied(owner, csrf_token="invalid")
        denied(owner, origin="https://example.invalid")
        denied(owner, route="not-the-device")
        denied(owner, grant_id="old-share")
        denied(owner, command="not-supported")
        denied(owner, cwd="not-supported")
        denied(owner, task_id="not-supported")
        page.get_by_role("button", name="Open project terminal").click()
        expect(page.locator("#state")).to_have_text("Connected")
        expect(page.get_by_role("heading")).to_have_text("Private device terminal")
        expect(page.locator(".bar")).to_contain_text("Project · fixture")
        terminal = page.locator(".xterm-rows")
        expect(terminal).to_contain_text("cwc-device$")
        line = page.get_by_role("textbox", name="Terminal input")
        expect(line).to_be_focused()
        session = page.locator("#session").get_attribute("data-id")
        denied(owner)  # single use
        denied(guest, "read", session=session)
        denied(owner, "read", session="other-session")
        denied(owner, "read", session=session, grant_id="old-share")
        denied(owner, "write", session=session, bytes="invalid*")

        keys = page.keyboard

        def send(command):
            expect(line).to_be_focused()
            keys.type(command)
            keys.press("Enter")

        send("pwd")
        expect(terminal).to_contain_text("/tmp/cwc-private-browser-")
        keys.type("cat fixture-so")
        keys.press("Tab")
        expect(terminal).to_contain_text("cat fixture-source.txt")
        keys.press("Enter")
        expect(terminal).to_contain_text("device-side-marker")
        send("sleep 30")
        expect(terminal).to_contain_text("sleep 30")
        keys.press("Control+c")
        send("echo shell'-'resumed")
        expect(terminal).to_contain_text("shell-resumed")

        # Vim saves the actual device-side fixture file. The controller checks
        # its bytes independently after the private PTY has been revoked.
        send("vim -Nu NONE -n -i NONE --noplugin result.txt")
        expect(terminal).not_to_contain_text("shell-resumed")
        keys.press("i")
        keys.type("browser-edit")
        expect(terminal).to_contain_text("browser-edit")
        keys.press("Escape")
        keys.type(":wq")
        keys.press("Enter")
        expect(terminal).to_contain_text("cwc-device$")
        expect(terminal).not_to_contain_text("browser-edit")
        send("cat result.txt")
        expect(terminal).to_contain_text("browser-edit")
        old_size = page.locator("#size").inner_text()
        page.set_viewport_size({"width": 390, "height": 844})
        expect(page.locator("#size")).not_to_have_text(old_size)
        cols, rows = page.locator("#size").inner_text().split(" × ")
        send("stty size")
        expect(terminal).to_contain_text(rows + " " + cols)
        send("sleep 30 & echo child'-'started")
        expect(terminal).to_contain_text("child-started")
        end = os.environ["CWC_TEST_PRIVATE_END"]
        if end == "disconnect":
            owner.set_offline(True)
        device(end, "revoked")
        if end == "disconnect":
            owner.set_offline(False)
        expect(page.locator("#state")).to_contain_text("Session ended")
        expect(line).to_have_count(0)
        expect(page.locator("#screen")).to_be_empty()
        denied(owner, "read", session=session)
        denied(owner, "write", session=session, bytes="eA")
        denied(owner)
        assert not errors, errors
        assert not page.evaluate("window.violations"), page.evaluate("window.violations")
    finally:
        browser.close()
