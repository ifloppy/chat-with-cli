"""Embedded CWC consent window. No credentials, capture, or input APIs."""
import json
import os
import sys
import time

from PySide6.QtCore import QSocketNotifier, QTimer, Qt
from PySide6.QtWidgets import QApplication, QHBoxLayout, QLabel, QPushButton, QVBoxLayout, QWidget


class DesktopConsent(QWidget):
    def __init__(self, request):
        super().__init__()
        host = request["Purpose"] == "host-desktop-v1"
        self.approved = False
        self.exposed = False
        self.deadline = request["ConfirmBy"]
        self.expiry = request["ExpiresAt"]
        self.setWindowTitle("CWC · 当前桌面授权")
        self.setWindowFlag(Qt.WindowType.WindowStaysOnTopHint)
        self.setWindowFlag(Qt.WindowType.WindowMinimizeButtonHint, False)
        self.setMinimumWidth(420)
        self.setMaximumWidth(590)
        self.setStyleSheet("""
            QWidget { background:#f7fbff; color:#0d2744; font-size:15px; }
            QLabel#heading { font-size:21px; font-weight:700; }
            QLabel#warning { color:#8a3400; }
            QPushButton { min-height:40px; padding:0 12px; border-radius:8px;
                          background:#1855c4; color:white; font-weight:600; }
            QPushButton:disabled { background:#6b7480; }
            QPushButton#stop { background:#b51a36; }
            QPushButton:focus { border:3px solid #142947; }
        """)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 18, 22, 20)
        layout.setSpacing(12)

        def label(text, name=""):
            item = QLabel()
            item.setTextFormat(Qt.TextFormat.PlainText)
            item.setWordWrap(True)
            item.setObjectName(name)
            item.setText(text)
            layout.addWidget(item)
            return item

        self.heading = label("是否允许控制当前桌面？", "heading")
        if host:
            label("来自 " + request["Origin"] + "\n这台电脑：" + os.uname().nodename)
            self.warning = label("仅在你刚从本人账号发起请求时允许。对方可以看见所选屏幕，并操作键鼠。"
                                 "站点管理员也能看到共享内容。", "warning")
        else:
            label("私有服务：" + request["Origin"] + "\n设备：" + request["Route"] +
                  "\n所有者：" + request["OwnerID"] + "\n浏览器：" + request["BrowserID"] +
                  "\n本次请求：" + request["GrantID"])
            self.warning = label("这不是隔离桌面。对方可以看到你选择的屏幕，并向当前会话发送键鼠操作。"
                                 "请先核对浏览器和设备，只批准你本人发起的请求。", "warning")
        self.status = label("允许后，请在系统弹窗选择屏幕。本次最多 5 分钟，可随时停止。")
        self.remaining = label("")
        buttons = QHBoxLayout()
        self.stop = QPushButton("拒绝")
        self.stop.setObjectName("stop")
        self.stop.clicked.connect(self.close)
        buttons.addWidget(self.stop)
        self.allow = QPushButton("仅本次允许并选屏")
        self.allow.setEnabled(False)
        self.allow.clicked.connect(self.approve)
        buttons.addWidget(self.allow)
        layout.addLayout(buttons)
        if host and request.get("LocalAuto") is True:
            self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating, True)
            self.approved = True
            self.deadline = self.expiry
            self.allow.hide()
            self.stop.setText("立即停止控制")
            self.heading.setText("当前桌面 · 已按本机设置允许")
            self.status.setText("请在系统弹窗选择或拒绝共享。关闭此窗口即可停止。")
        else:
            self.stop.setFocus()
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.check)
        self.timer.start(250)
        self.events = QSocketNotifier(0, QSocketNotifier.Type.Read, self)
        self.events.activated.connect(self.update_status)

    def shown(self):
        handle = self.windowHandle()
        return self.isVisible() and not self.isMinimized() and handle is not None and handle.isExposed()

    def check(self):
        remaining = self.deadline - int(time.time())
        if remaining <= 0 or (self.exposed and not self.shown()):
            self.close()
            return
        if not self.shown():
            return
        self.exposed = True
        self.remaining.setText(("最迟结束：" if self.approved else "确认时限：") +
                               f"{remaining // 60:02d}:{remaining % 60:02d}")
        self.allow.setEnabled(not self.approved)
        os.write(1, b".")

    def approve(self):
        if self.approved or not self.shown() or not self.exposed or time.time() >= self.deadline:
            self.close()
            return
        self.approved = True
        self.deadline = self.expiry
        self.allow.hide()
        self.stop.setText("立即停止控制")
        self.stop.setFocus()
        self.heading.setText("已允许本次请求，等待系统选屏")
        self.status.setText("关闭此窗口或按 Esc 结束。你也可以在系统选屏窗口拒绝共享。")
        os.write(1, b"Y")

    def update_status(self):
        if os.read(0, 32) != b"sharing\n" or not self.approved:
            self.close()
            return
        self.heading.setText("正在共享当前桌面和键鼠")
        self.status.setText("请保持此窗口可见。点击立即停止、关闭窗口或在此窗口按 Esc 结束。")

    def keyPressEvent(self, event):
        if event.key() == Qt.Key.Key_Escape:
            self.close()
        else:
            super().keyPressEvent(event)

    def hideEvent(self, event):
        if self.exposed:
            QApplication.quit()
        super().hideEvent(event)


def create_window():
    request = json.loads(sys.stdin.buffer.readline(4096))
    app = QApplication(["cwc-private-desktop"])
    # The portal keeps absolute pointer coordinates on the selected stream,
    # but keyboard input goes to the seat's focused window. Do not start a
    # multi-monitor session, or continue through a display layout change.
    screens = app.screens()
    if len(screens) != 1:
        raise SystemExit("CWC current desktop requires exactly one screen")
    window = DesktopConsent(request)
    app.screenAdded.connect(window.close)
    app.screenRemoved.connect(window.close)
    screens[0].geometryChanged.connect(window.close)
    screens[0].logicalDotsPerInchChanged.connect(window.close)
    window.show()
    return app, window
