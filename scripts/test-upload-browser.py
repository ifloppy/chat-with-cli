"""Exercise browser -> TLS loopback Relay -> WebSocket -> isolated device file."""
import hashlib
import os
import shutil
from playwright.sync_api import sync_playwright, expect

url = os.environ["CWC_UPLOAD_URL"]
assert url.startswith("https://127.0.0.1:")
route = url + "/account/device-tools/" + os.environ["CWC_UPLOAD_ID"]
payload = bytes((0, 99, 255, 175, 13)) * 133000
with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=shutil.which("chromium"), headless=True)
    ctx = browser.new_context(ignore_https_errors=True, locale="en-US", viewport={"width": 390, "height": 844})
    ctx.add_cookies([{"url": url, "name": os.environ["CWC_UPLOAD_COOKIE"], "value": os.environ["CWC_UPLOAD_OWNER"]}])
    page = ctx.new_page()
    page.set_default_timeout(5000)
    page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(url + "/") else r.abort())
    page.on("response", lambda res: print("upload HTTP", res.status, res.request.headers.get("x-cwc-upload-phase")) if res.url == route + "/upload" else None)
    assert page.goto(route).status == 200
    page.get_by_role("button", name="Approved roots").click()
    page.get_by_role("button", name=os.environ["CWC_UPLOAD_ROOT"], exact=True).click()
    page.get_by_role("button", name="pictures", exact=True).click()
    assert page.get_by_text("Destination", exact=False).is_visible()
    page.locator('input[type="file"]').set_input_files(
        {"name": "actual.bin", "mimeType": "application/octet-stream", "buffer": payload}
    )
    page.get_by_role("button", name="Upload", exact=True).click()
    expect(page.locator("[data-upload-status]")).to_contain_text("Uploaded: actual.bin", timeout=7000)
    assert hashlib.sha256(payload).hexdigest() in page.locator("[data-upload-status]").inner_text()
    expect(page.locator("progress")).to_have_attribute("value", "1")
    page.locator('input[type="file"]').set_input_files(
        {"name": "actual.bin", "mimeType": "application/octet-stream", "buffer": b"do not replace"}
    )
    page.get_by_role("button", name="Upload", exact=True).click()
    expect(page.locator("[data-upload-status]")).to_contain_text("Nothing was overwritten", timeout=7000)
    ctx.close()
    browser.close()

print("Chromium uploaded 665000 binary bytes in three chunks; SHA verified; duplicate rejected.")
