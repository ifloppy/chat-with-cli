# Appended only to the isolated, test-only Python invocation. Exercise
# real offscreen Qt widgets, never send events to the host Wayland seat.
from PySide6.QtTest import QTest

app, window = create_window()
assert app.platformName() == "offscreen"
assert window.stop.text() == "拒绝" and not window.approved
mode = sys.argv[1]
test_control = QSocketNotifier(3, QSocketNotifier.Type.Read)

def approve_or_decline():
    if mode == "timeout":
        return
    target = window.stop if mode == "reject" else window.allow
    QTest.mouseClick(target, Qt.MouseButton.LeftButton)

def local_action():
    test_control.setEnabled(False)
    action = os.read(3, 1)
    if action != b"q" or not window.approved or window.stop.text() != "立即停止控制":
        os._exit(5)
    if mode == "hide":
        window.hide()
    elif mode == "display-added":
        app.screenAdded.emit(app.primaryScreen())
    elif mode == "resized":
        app.primaryScreen().geometryChanged.emit(app.primaryScreen().geometry())
    elif mode == "stalled":
        window.timer.stop()
    else:
        QTest.mouseClick(window.stop, Qt.MouseButton.LeftButton)

test_control.activated.connect(local_action)
QTimer.singleShot(550, approve_or_decline)
sys.exit(app.exec())
