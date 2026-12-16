"""Exercise browser-only device tools against disposable loopback test fixtures."""
import os
import shutil
from playwright.sync_api import sync_playwright

url = os.environ["CWC_BROWSER_DEVICE_URL"]
assert url.startswith("https://127.0.0.1:")
route = url + "/account/device-tools/" + os.environ["CWC_BROWSER_DEVICE_ID"]

with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=shutil.which("chromium"), headless=True)
    for role in ("guest", "owner"):
        ctx = browser.new_context(ignore_https_errors=True, locale="en-US", viewport={"width": 390, "height": 844})
        ctx.add_cookies(
            [{"url": url, "name": os.environ["CWC_BROWSER_DEVICE_COOKIE"],
              "value": os.environ["CWC_BROWSER_DEVICE_" + role.upper()]}]
        )
        page = ctx.new_page()
        page.set_default_timeout(5000)
        # The fixture has no dependency on or authorization for other networks.
        page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(url + "/") else r.abort())
        response = page.goto(route)
        if role == "guest":
            assert response.status == 404
            ctx.close()
            continue
        assert response.status == 200
        assert page.get_by_role("button", name="Sample CPU and memory").count() == 1, page.locator("body").inner_text()
        page.get_by_role("button", name="Sample CPU and memory").click()
        assert page.get_by_text("Memory", exact=True).is_visible()
        assert page.get_by_text("CPU", exact=True).is_visible()
        page.get_by_role("button", name="Approved roots").click()
        page.get_by_role("button", name=os.environ["CWC_BROWSER_DEVICE_ROOT"], exact=True).click()
        page.get_by_role("button", name="pictures", exact=True).click()
        assert page.get_by_text("photo.txt", exact=True).is_visible()
        assert not page.get_by_text("private file content", exact=True).count()
        page.get_by_role("button", name="Go up", exact=True).click()
        assert page.get_by_role("button", name="pictures", exact=True).is_visible()
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        ctx.close()
    browser.close()

print("Chromium: owner resource counters, folder navigation, mobile width and cross-account denial passed.")
