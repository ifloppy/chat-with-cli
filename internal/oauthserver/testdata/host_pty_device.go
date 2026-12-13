// This file is present only in a test overlay. It cannot authorize a session
// in a real binary. The desktop and shell have no access to the operator's
// home, display, login bus, or network.
package engine

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
)

// HostPTYFixture uses the normal Linux process supervisor around a test-only
// shell wrapper. Its only writable host bind is the disposable fixture home.
func (e *Engine) HostPTYFixture(home string, decisions *os.File, prompts *atomic.Int32, autoApprove func() string) (HostTerminal, error) {
	if !filepath.IsAbs(home) || filepath.Base(home) != "fixture-home" {
		return nil, errPrivatePTY
	}
	local := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(local, 0700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(local, "fixture-check"), []byte("#!/bin/sh\necho local-tool-ok\n"), 0700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(home, ".bashrc"), []byte("PS1='fixture-home$ '\n"), 0600); err != nil {
		return nil, err
	}
	shell := filepath.Join(home, "fixture-shell")
	const wrapper = `#!/bin/sh
set -eu
exec /usr/bin/bwrap --unshare-all --die-with-parent --cap-drop ALL \
    --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
    --dev /dev --proc /proc --tmpfs /tmp --bind "$HOME" "$HOME" --chdir "$HOME" \
    --setenv SHELL /bin/bash -- /bin/bash "$@"
`
	if err := os.WriteFile(shell, []byte(wrapper), 0700); err != nil {
		return nil, err
	}
	h := &hostProvider{e: e, autoApprove: autoApprove, account: hostAccount{name: "fixture-user", shell: shell, home: home, path: local + ":/usr/bin:/bin"}}
	h.prompt = func(ctx context.Context) (*exec.Cmd, error) {
		const script = `
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QLineEdit
app,window=create_window()
assert not window.findChildren(QLineEdit)
assert app.platformName()=="offscreen"
auto = sys.argv[1] == "1"
if auto:
    assert window.approved and not window.allow.isVisible()
    assert window.stop.isVisible() and window.stop.text()=="立即停止"
else:
    assert not window.allow.isEnabled()
    assert window.stop.text()=="拒绝" and not window.approved
def decision():
    msg=os.read(3,8)
    if msg in (b"cancel",b"reject"):
        QTest.mouseClick(window.stop,Qt.MouseButton.LeftButton)
    elif msg==b"allow":
        assert not auto
        def click_once():
            assert window.allow.isEnabled() and window.exposed and not window.approved
            assert window.stop.hasFocus()
            QTest.mouseClick(window.allow,Qt.MouseButton.LeftButton)
        QTimer.singleShot(500,click_once)
    else:
        window.close()
channel=QSocketNotifier(3,QSocketNotifier.Type.Read)
channel.activated.connect(lambda *_:decision())
def mark_visible():
    if window.isVisible():
        with open(os.path.join(os.environ["HOME"],"visible"),"a") as f:
            f.write("1")
QTimer.singleShot(450,mark_visible)
sys.exit(app.exec())
`
		prompts.Add(1)
		cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-B", "-u", "-c", hostConsentWindow+script, os.Getenv("CWC_TEST_AUTO"))
		cmd.Dir = "/"
		cmd.Env = []string{"QT_QPA_PLATFORM=offscreen", "HOME=" + home, "PATH=/usr/bin", "LANG=C.UTF-8"}
		cmd.ExtraFiles = []*os.File{decisions}
		return cmd, nil
	}
	return h, nil
}

func HostPTYFixturePromptPending(h HostTerminal) bool {
	return h.(*hostProvider).pending.Load()
}
