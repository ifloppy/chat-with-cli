"""Compile an isolated desktop test only. No test hooks in release builds."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

engine = Path("internal/engine")
server = Path("internal/oauthserver")
with tempfile.TemporaryDirectory(prefix="cwc-desktop-test-") as directory:
    tmp = Path(directory)
    mapping = {}

    def add(source, data):
        file = tmp / source.name
        file.write_text(data)
        mapping[str(source.absolute())] = str(file)

    # Reuse the same isolated D-Bus service as the provider-level tests.
    portal = (engine / "current_desktop_linux_test.go").read_text()
    # A rejected request alone would not prove the chooser really ran.
    marker = "if session != testPortalPath || f.deny {"
    assert portal.count(marker) == 1
    portal = portal.replace(marker, 'if os.Getenv("CWC_QT_ACTION") == "auto-portal-denied" { f.events <- "portal-start" }; ' + marker)
    portal += """
func FixtureSelectedMonitor(t *testing.T, decline bool) <-chan string {
 return newPortalStub(t,"BLUE",decline).events
}
"""
    add(engine / "synthetic_monitor_linux.go", portal)
    source = engine / "desktop_consent_linux.go"
    ui = source.read_text()
    before = "identity, token, waylandConsentWindow)"
    assert ui.count(before) == 1
    ui = ui.replace(before, "identity, token, syntheticWindow)")
    ui += """
func syntheticWindow(ctx context.Context)(*exec.Cmd,error){
 if os.Getenv("XDG_RUNTIME_DIR")!="/run/test" || os.Getenv("WAYLAND_DISPLAY")!="" || os.Getenv("DISPLAY")!="" ||
 os.Getenv("CWC_CURRENT_DESKTOP_FIXTURE")!="1" {return nil,errCurrentDesktop}
 qt:=consentWindow+`
from PySide6.QtTest import QTest
app, window = create_window()
assert app.platformName() == 'offscreen'
from PySide6.QtWidgets import QLineEdit
assert not window.findChildren(QLineEdit)
assert len(window.findChildren(QPushButton)) == 2  # Reject or allow, no extra challenge
if sys.argv[1].startswith("auto-"):
    assert window.approved and not window.allow.isVisible()
    assert window.stop.isVisible() and window.stop.text() == "立即停止控制"
    if sys.argv[1] == "auto-localstop":
        def stop_locally():
            if os.path.exists(sys.argv[2]):
                QTest.mouseClick(window.stop, Qt.MouseButton.LeftButton)
            else:
                QTimer.singleShot(80, stop_locally)
        QTimer.singleShot(80, stop_locally)
else:
    assert not window.approved and window.allow.isVisible()
    target = window.stop if sys.argv[1] == "deny" else window.allow
    QTimer.singleShot(800, lambda: QTest.mouseClick(target, Qt.MouseButton.LeftButton))
sys.exit(app.exec())
`
 cmd:=exec.CommandContext(ctx,"/usr/bin/python3","-I","-B","-u","-c",qt,os.Getenv("CWC_QT_ACTION"),os.Getenv("CWC_QT_LOCAL_STOP"))
 cmd.Env=[]string{"PATH=/usr/bin","XDG_RUNTIME_DIR=/run/test","LANG=C.UTF-8","HOME=/home/test","QT_QPA_PLATFORM=offscreen"}
 return cmd,nil
}
"""
    add(source, ui)
    add(server / "current_desktop_link_linux_test.go", (server / "testdata/owner_desktop_e2e.go").read_text())
    overlay = tmp / "overlay.json"
    overlay.write_text(json.dumps({"Replace": mapping}))
    subprocess.run(["go", "test", "-race", "-overlay=" + str(overlay), "-c",
                    "-o", sys.argv[1], "./internal/oauthserver"], check=True)
