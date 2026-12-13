"""Synthetic owner on a test-only loopback TLS controller, never a real Relay."""
import os
import re
import shutil
import sys
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright


url = os.environ["CWC_TEST_PRIVATE_URL"]
target = urlsplit(url)
assert target.scheme == "https" and target.hostname == "127.0.0.1" and target.port
assert not target.path and not target.username
host = os.environ.get("CWC_TEST_HOST_MODE") == "1"
auto = host and os.environ.get("CWC_TEST_AUTO") == "1"
prefix = url + ("/account/host-terminal" if host else "/account/private-terminal")
account = url + ("/account" if host else "/admin")
password = os.environ.pop("CWC_TEST_PRIVATE_PASSWORD")
guest_cookie = os.environ.pop("CWC_TEST_GUEST")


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
        def context():
            ctx = browser.new_context(locale="en-US")
            ctx.route("**/*", lambda route: route.continue_()
                      if route.request.url.startswith(url + "/") else route.abort())
            return ctx

        def admin_csrf(ctx):
            response = ctx.request.get(account)
            assert response.ok
            return re.search(r'name="csrf_token" value="([^"]+)"', response.text()).group(1)

        def login(ctx):
            response = ctx.request.post(account + "/login", form={
                "csrf_token": admin_csrf(ctx), "username": "owner", "password": password,
            }, headers={"Origin": url}, max_redirects=0)
            assert response.status == 303, response.status

        anonymous = context()
        guest = context()
        guest.add_cookies([{
            "name": os.environ["CWC_TEST_COOKIE"], "value": guest_cookie, "url": url + "/",
            "secure": True, "httpOnly": True, "sameSite": "Strict",
        }])
        owner, other = context(), context()
        unauthenticated = anonymous.request.get(prefix)
        assert unauthenticated.status == 403
        if host:
            assert unauthenticated.headers["x-cwc-login"] == "/account"
            assert b'href="/account"' in unauthenticated.body()
        assert guest.request.get(prefix).status == 403
        login(owner)
        login(other)
        page = owner.new_page()
        page.set_default_timeout(7000)
        errors = []
        page.on("pageerror", lambda exc: errors.append(str(exc)))
        page.add_init_script("""window.violations = [];
            document.addEventListener('securitypolicyviolation', event =>
              window.violations.push(event.effectiveDirective));""")
        if host:
            if os.environ["CWC_TEST_PRIVATE_END"] == "pending":
                # Losing the login between page load and submit goes back to
                # standard sign-in; there is no fallback password form.
                stale = context()
                login(stale)
                stale_page = stale.new_page()
                stale_page.set_default_timeout(7000)
                assert stale_page.goto(prefix).ok
                stale.clear_cookies()
                stale_page.get_by_role("button", name="申请主机终端").click()
                expect(stale_page).to_have_url(account)
                expect(stale_page.locator('form[action="/account/login"]')).to_have_count(1)
                stale.close()
            assert b"data-host-terminal" not in guest.request.get(account).body()
            assert b"data-host-terminal" not in guest.request.get(account + "/workbench").body()
            assert b"data-host-terminal" in owner.request.get(account).body()
            assert page.goto(account + "/workbench?lang=zh-CN").ok
            expect(page.get_by_text("隔离终端（PTY）", exact=True)).to_have_count(1)
            page.get_by_role("link", name="打开主机终端").click()
            expect(page).to_have_url(prefix)
        else:
            assert page.goto(prefix).ok
        form = page.locator("form").evaluate("el => Object.fromEntries(new FormData(el))")
        csrf = page.locator("form").get_attribute("data-csrf")

        def denied(ctx, op="approve", origin=url, token=None, **fields):
            body = {**form, **fields} if op == "approve" else fields
            response = ctx.request.post(prefix + "/" + op, form=body,
                                        headers={"Origin": origin, "X-CWC-Owner-CSRF": token or csrf})
            assert response.status == 403, (op, response.status)

        denied(anonymous)
        denied(guest)
        denied(other)
        denied(owner, token="invalid")
        denied(owner, origin="https://example.invalid")
        denied(owner, route="not-the-device")
        denied(owner, project_write="no")
        denied(owner, command="not-supported")
        denied(owner, cwd="not-supported")
        denied(owner, task_id="not-supported")
        if host:
            assert set(form) == {"purpose", "route", "input", "confirm"}
            expect(page.locator("input:not([type=hidden])")).to_have_count(0)
            expect(page.locator("body")).not_to_contain_text("确认码")
            expect(page.locator("button:visible")).to_have_count(1)
            expect(page.locator("#status")).to_contain_text("默认在本机")
            expect(page.locator("body")).to_contain_text("Test laptop")
            assert form["route"] not in page.locator("body").inner_text()
            denied(owner, password=password)
            denied(owner, host_terminal_auto_approve="true")
            denied(owner, auto_approve="true")
        request = page.get_by_role("button", name="申请主机终端" if host else "Request project terminal")
        if host and os.environ["CWC_TEST_PRIVATE_END"] == "pending":
            denied(other, "stop")
            denied(guest, "stop")
            denied(owner, "stop", token="invalid")
            denied(owner, "stop", origin="https://example.invalid")
            for mode in ("stop", "unload", "abort"):
                if mode != "stop":
                    assert page.goto(prefix).ok
                    expect(page.locator("input:not([type=hidden])")).to_have_count(0)
                request.click()
                device(mode, "shown")
                assert owner.request.get(prefix + "/session").status == 403
                denied(owner, "write", session="not-yet-open", bytes="eA")
                if mode == "stop":
                    page.get_by_role("button", name="取消申请").click()
                    expect(page.locator("#status")).to_contain_text("已取消")
                elif mode == "unload":
                    assert page.goto(account).ok
                else:
                    # Lose the explicit cancellation POST: the aborted
                    # approval request alone must dismiss the device prompt.
                    page.route(prefix + "/stop", lambda route: route.abort())
                    page.evaluate("controller.abort()")
                device("canceled", "gone")
            assert not errors, errors
            raise SystemExit(0)
        if not auto:
            request.click()
            device("deny", "confirmed")
            expect(page.locator("#status")).to_contain_text("已拒绝" if host else "declined")
            assert page.goto(prefix).ok
            if host:
                expect(page.locator("input:not([type=hidden])")).to_have_count(0)
        request.click()
        if not auto:
            device("allow", "confirmed")
        expect(page.locator("#state")).to_have_text("Connected")
        expect(page.get_by_role("heading")).to_have_text("主机终端" if host else "Private device terminal")
        expect(page.locator(".bar")).to_contain_text("真实用户会话" if host else "Project · read/write")
        terminal = page.locator(".xterm-rows")
        prompt = "fixture-home$" if host else "cwc-device$"
        expect(terminal).to_contain_text(prompt)
        line = page.get_by_role("textbox", name="Terminal input")
        expect(line).to_be_focused()
        session = page.locator("#session").get_attribute("data-id")
        csrf = page.locator("#session").get_attribute("data-csrf")
        denied(owner)
        denied(guest, "read", session=session)
        denied(other, "read", session=session)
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
        if host:
            expect(terminal).to_contain_text(os.environ["CWC_TEST_HOST_HOME"])
            send('test "$PWD" = "$HOME" && test ! -e /work && echo real"-"home')
            expect(terminal).to_contain_text("real-home")
            send('echo uid:$(id -u)')
            expect(terminal).to_contain_text("uid:" + os.environ["CWC_TEST_HOST_UID"])
            send("awk '/^NoNewPrivs:/ {print \"nnp:\",$2}' /proc/self/status")
            expect(terminal).to_contain_text("nnp: 1")
            send("fixture-check")
            expect(terminal).to_contain_text("local-tool-ok")
            send("cd real-project")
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
        expect(terminal).to_contain_text(prompt)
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
        elif end == "logout":
            response = owner.request.post(account + "/logout", form={"csrf_token": admin_csrf(owner)},
                                          headers={"Origin": url}, max_redirects=0)
            assert response.status == 303
        if end == "browserstop":
            device(end, "stop-now")
            page.get_by_role("button", name="Stop terminal").click()
            assert sys.stdin.readline().strip() == "revoked"
        else:
            device(end, "revoked")
        if end == "disconnect":
            owner.set_offline(False)
        expect(page.locator("#state")).to_contain_text("Stopped" if end == "browserstop" else "Session ended")
        expect(line).to_have_count(0)
        expect(page.locator("#screen")).to_be_empty()
        denied(owner, "read", session=session)
        denied(owner, "write", session=session, bytes="eA")
        denied(owner)
        assert not errors, errors
        assert not page.evaluate("window.violations"), page.evaluate("window.violations")
    finally:
        browser.close()
