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
target = window.stop if sys.argv[1] == "deny" else window.allow
if window.code and sys.argv[1] != "deny":
    def localcode():
        assert not window.allow.isEnabled()
        window.entry.setText(window.code)
    QTimer.singleShot(300, localcode)
QTimer.singleShot(800, lambda: QTest.mouseClick(target, Qt.MouseButton.LeftButton))
sys.exit(app.exec())
`
 cmd:=exec.CommandContext(ctx,"/usr/bin/python3","-I","-B","-u","-c",qt,os.Getenv("CWC_QT_ACTION"))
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
