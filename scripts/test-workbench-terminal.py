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
        errors = []
        guest.on("pageerror", lambda exc: errors.append(str(exc)))
        guest.add_init_script("""window.violations = [];
            document.addEventListener('securitypolicyviolation', event =>
              window.violations.push(event.effectiveDirective + ":" + event.blockedURI));""")
        line = guest.get_by_role("textbox", name="Terminal input")
        screen = guest.locator("#screen .xterm-rows")
        keyboard = guest.keyboard

        def start():
            guest.get_by_role("button", name="Open Terminal").click()
            expect(guest.locator("#state")).to_have_text("Connected")
            expect(screen).to_contain_text("cwc$")
            expect(line).to_be_focused()
            assert not errors, errors
            assert not guest.evaluate("window.violations"), guest.evaluate("window.violations")

        def send(command):
            expect(line).to_be_focused()
            keyboard.type(command)
            keyboard.press("Enter")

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
        # A visible partial command and a completed filename before Return
        # prove that the keys reached the PTY, not a local line editor.
        send("echo pr''oof > test-marker")
        keyboard.type("cat test-mar")
        expect(screen).to_contain_text("cat test-mar")
        keyboard.press("Tab")
        expect(screen).to_contain_text("cat test-marker")
        keyboard.press("Enter")
        expect(screen).to_contain_text("proof")
        keyboard.press("ArrowUp")
        expect(screen.get_by_text("cat test-marker", exact=False)).to_have_count(2)
        keyboard.press("Control+u")
        keyboard.type("echo fnal")
        for _ in range(3):
            keyboard.press("ArrowLeft")
        keyboard.press("i")
        keyboard.press("Enter")
        expect(screen).to_contain_text("final")
        send(r"printf '\033[31m%s%s\033[0m\n' red -text")
        expect(screen.locator(".xterm-fg-1")).to_contain_text("red-text")
        send("sleep 30")
        expect(screen).to_contain_text("sleep 30")
        keyboard.press("Control+c")
        send("echo keyboard'-'interrupt")
        expect(screen).to_contain_text("keyboard-interrupt")
        # Explicit DEC alternate-buffer round trip, independent of the installed
        # editor's terminfo configuration. The existing screen must be restored.
        send(r"printf '\033[?1049h\033[H%s%s' alt -screen; read -rsn1; printf '\033[?1049l'")
        expect(screen).to_contain_text("alt-screen")
        expect(screen).not_to_contain_text("keyboard-interrupt")
        keyboard.press("x")
        expect(screen).to_contain_text("keyboard-interrupt")
        expect(screen).not_to_contain_text("alt-screen")
        if os.environ.get("CWC_TEST_VIM") == "1":
            send("TERM=xterm-256color vim -Nu NONE -n -i NONE --noplugin note.txt")
            expect(screen).not_to_contain_text("keyboard-interrupt")
            keyboard.press("i")
            keyboard.type("editor-save")
            expect(screen).to_contain_text("editor-save")
            keyboard.press("Escape")
            keyboard.type(":wq")
            keyboard.press("Enter")
            expect(screen).to_contain_text("cwc$")
            expect(screen).not_to_contain_text("editor-save")
            send("cat note.txt")
            expect(screen).to_contain_text("editor-save")
            print("Chromium: Vim in a disposable, isolated test-only PTY saved and exited.")
        assert not errors, errors
        assert not guest.evaluate("window.violations"), guest.evaluate("window.violations")
        # Terminal text must not produce clickable links, change the page
        # title or bypass CSP. No navigation or clipboard access is requested.
        send(r"printf '\033]2;ignored\007\033]8;;https://example.invalid\007%s%s\033]8;;\007\n' plain -label")
        expect(screen).to_contain_text("plain-label")
        expect(guest.locator("#screen a")).to_have_count(0)
        assert guest.title() == "Isolated terminal · CWC"
        old_size = guest.locator("#size").inner_text()
        guest.set_viewport_size({"width": 390, "height": 844})
        expect(guest.locator("#size")).not_to_have_text(old_size)
        cols, rows = guest.locator("#size").inner_text().split(" × ")
        assert guest.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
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
        expect(line).to_have_count(0)
        expect(guest.locator("#stop")).to_be_disabled()
        assert not errors, errors
        assert not guest.evaluate("window.violations"), guest.evaluate("window.violations")
        assert guest.goto(url).ok
        expect(guest.get_by_role("button", name="Open Terminal")).to_have_count(0)
        print("Chromium: real guest PTY, account and workbench tabs, Tab, history, arrows, VT color, Ctrl+C, resize, interrupt, stop, fresh scratch and owner revocation passed.")
    finally:
        browser.close()
