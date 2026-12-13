# Embedded helper for the private bubblewrap namespace ONLY.
import base64
import io
import json
import os
import resource
import subprocess as sp
import sys
import time

from PIL import ImageGrab

# Never attach to a pre-existing server or inherit a physical device.
runtime = "/run/user/guest"
if (os.getenv("CWC_PRIVATE_DISPLAY") != "1" or os.getenv("HOME") != "/home/guest"
        or os.getenv("XDG_RUNTIME_DIR") != runtime or "DISPLAY" in os.environ
        or "WAYLAND_DISPLAY" in os.environ or os.path.exists("/dev/input")
        or os.path.exists("/dev/dri") or os.path.exists("/tmp/.X11-unix")
        or os.path.exists(runtime + "/cwc-private") or os.listdir("/home") != ["guest"]):
    sys.exit(1)
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
resource.setrlimit(resource.RLIMIT_FSIZE, (16 << 20, 16 << 20))
quiet = dict(stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
children = []


def start(*argv):
    children.append(sp.Popen(argv, **quiet))


def alive():
    if any(p.poll() is not None for p in children):
        sys.exit(1)


def wait_for(check):
    for _ in range(90):
        alive()
        if check():
            return
        time.sleep(0.035)
    sys.exit(1)


def x(*args):
    alive()
    # Inside a fresh network, PID, IPC and mount namespace; :41 is the
    # rootful server below, not the user's XWayland instance.
    return sp.check_output(["/usr/bin/xdotool", *map(str, args)], timeout=1,
                           stdin=sp.DEVNULL, stderr=sp.DEVNULL, text=True)


start("/usr/bin/kwin_wayland", "--virtual", "--width", "960", "--height", "620",
      "--no-global-shortcuts", "--no-lockscreen", "--socket", "cwc-private")
wait_for(lambda: os.path.exists(runtime + "/cwc-private"))
os.environ["WAYLAND_DISPLAY"] = "cwc-private"
start("/usr/bin/Xwayland", ":41", "-nolisten", "tcp", "-noreset", "-glamor", "off",
      "-extension", "GLX", "-geometry", "960x620")
del os.environ["WAYLAND_DISPLAY"]
os.environ.update(DISPLAY=":41", XDG_SESSION_TYPE="x11", QT_QPA_PLATFORM="xcb")
wait_for(lambda: sp.run(["/usr/bin/xrandr", "--current"], timeout=1, **quiet).returncode == 0)
scratch = "/home/guest/Scratch.txt"
with open(scratch, "x", encoding="utf-8") as file:
    file.write("CWC · Temporary desktop\nThis isolated scratchpad is erased on close.\n\n")
start("/usr/bin/kwrite", scratch)
start("/usr/bin/kcalc")
windows = {}


def find_apps():
    for name in ("kcalc", "kwrite"):
        try:
            windows[name] = int(x("search", "--onlyvisible", "--class", "^" + name + "$").splitlines()[0])
        except (IndexError, sp.CalledProcessError):
            return False
    return True


wait_for(find_apps)


def focus(name):
    win = windows[name]
    x("windowmove", win, 0, 0, "windowsize", win, 960, 620,
      "windowraise", win, "windowfocus", win)


focus("kwrite")
for line in sys.stdin:
    alive()
    req = json.loads(line)
    op = req["Op"]
    if op in windows:
        focus(op)
    elif op == "click":
        x("mousemove", req["X"], req["Y"], "click", 1)
    elif op == "key":
        key = req["Key"]
        if len(key) == 1:
            x("type", "--delay", "1", "--", key)
        else:
            x("key", key)
    elif op != "frame":
        sys.exit(1)
    if op != "frame":
        time.sleep(0.045)
    alive()
    image = ImageGrab.grab(xdisplay=":41")
    if image.size != (960, 620):
        sys.exit(1)
    buf = io.BytesIO()
    image.save(buf, format="JPEG", quality=78)
    print(base64.b64encode(buf.getvalue()).decode("ascii"), flush=True)
