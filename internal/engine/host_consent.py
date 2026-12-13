"""Owner-only host PTY approval. No network, subprocess or shell channel."""
import json
import os
import sys
import time

from PySide6.QtCore import QSocketNotifier, QTimer, Qt
from PySide6.QtWidgets import QApplication, QHBoxLayout, QLabel, QLineEdit, QPushButton, QVBoxLayout, QWidget


class HostPrompt(QWidget):
    def __init__(self, request):
        super().__init__()
        self.approved = self.exposed = False
        self.request = request
        self.setWindowTitle("CWC · 主机终端授权")
        self.setWindowFlag(Qt.WindowType.WindowStaysOnTopHint)
        self.setWindowFlag(Qt.WindowType.WindowMinimizeButtonHint, False)
        self.setMinimumWidth(440)
        self.setMaximumWidth(590)
        self.setStyleSheet("""
            QWidget { background:#f7fbff; color:#0d2744; font-size:15px; }
            QLabel#heading { font-size:21px; font-weight:700; }
            QLineEdit { padding:9px; background:white; border:1px solid #7691ae; }
            QPushButton { min-height:40px; padding:0 12px; border-radius:8px;
                          background:#1855c4; color:white; font-weight:600; }
            QPushButton:disabled { background:#6b7480; }
            QPushButton#stop { background:#b51a36; }
        """)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 18, 22, 20)
        layout.setSpacing(12)

        def label(value, name=""):
            text = QLabel()
            text.setTextFormat(Qt.TextFormat.PlainText)
            text.setWordWrap(True)
            text.setObjectName(name)
            text.setText(value)
            layout.addWidget(text)
            return text

        self.heading = label("是否允许本次主机终端？", "heading")
        label("站点：" + request["Origin"] + "\n账号：" + request["OwnerID"] +
              "\n设备：" + request["Route"] + "\n请求：" + request["GrantID"])
        label("这不是隔离终端。浏览器可以使用你的本机账户、访问主目录和网络、修改文件。"
              "站点管理员可以看到输入和输出。请只允许你本人发起的请求。")
        self.status = label("请输入浏览器显示的 6 位确认码，然后选择仅本次允许。")
        self.code = QLineEdit()
        self.code.setMaxLength(6)
        self.code.setEchoMode(QLineEdit.EchoMode.Password)
        layout.addWidget(self.code)
        self.time = label("")
        buttons = QHBoxLayout()
        self.stop = QPushButton("拒绝")
        self.stop.setObjectName("stop")
        self.stop.clicked.connect(self.close)
        buttons.addWidget(self.stop)
        self.allow = QPushButton("仅本次允许")
        self.allow.setEnabled(False)
        self.allow.clicked.connect(self.approve)
        buttons.addWidget(self.allow)
        layout.addLayout(buttons)
        self.stop.setFocus()
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.check)
        self.timer.start(200)
        self.eof = QSocketNotifier(0, QSocketNotifier.Type.Read, self)
        self.eof.activated.connect(lambda *_: self.close())

    def shown(self):
        handle = self.windowHandle()
        return self.isVisible() and not self.isMinimized() and handle is not None and handle.isExposed()

    def check(self):
        limit = self.request["ExpiresAt" if self.approved else "ConfirmBy"]
        left = limit - int(time.time())
        if left <= 0 or (self.exposed and not self.shown()):
            self.close()
            return
        if not self.shown():
            return
        self.exposed = True
        self.time.setText(("最迟结束：" if self.approved else "确认时限：") + f"{left // 60:02d}:{left % 60:02d}")
        self.allow.setEnabled(not self.approved and len(self.code.text()) == 6)
        os.write(1, b".")

    def approve(self):
        if (not self.exposed or self.approved or not self.shown() or
                time.time() >= self.request["ConfirmBy"] or
                self.code.text() != self.request["BrowserID"][:6]):
            self.close()
            return
        self.approved = True
        self.code.clear()
        self.code.hide()
        self.allow.hide()
        self.heading.setText("主机终端已授权")
        self.status.setText("保持窗口可见。关闭、按 Esc 或点击“立即停止”即可撤销。")
        self.stop.setText("立即停止")
        self.stop.setFocus()
        os.write(1, b"Y")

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
    app = QApplication(["cwc-host-terminal"])
    window = HostPrompt(request)
    window.show()
    return app, window
