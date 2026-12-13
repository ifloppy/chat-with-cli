#!/usr/bin/env bash
# Nothing from the host graphical session is mounted or exported. Compile a
# race-instrumented test, then generate two independent color bars in tmpfs.
set -euo pipefail
cd "$(dirname "$0")/.."
browser=()
case ${1:-} in
  "") ;;
  --browser|--private)
    driver=${CWC_TEST_PLAYWRIGHT_DRIVER:-$(python3 -B -P -c 'from importlib.util import find_spec; from pathlib import Path; print(Path(find_spec("playwright").origin).parent / "driver/package")')}
    [[ "$driver" = /* && -f "$driver/index.js" && -d "$driver/lib" && -x /usr/lib/chromium/chromium ]]
    script=test-current-browser.cjs
    if [[ "$1" == --private ]]; then script=test-private-desktop.cjs; fi
    browser=(--ro-bind "$driver" /test-driver --ro-bind "$PWD/scripts/$script" /test-browser.cjs
             --setenv CWC_CURRENT_DESKTOP_BROWSER 1 --ro-bind /etc/fonts /etc/fonts)
    ;;
  --consent)
    browser=(--setenv CWC_CURRENT_DESKTOP_CONSENT 1 --ro-bind /etc/fonts /etc/fonts)
    ;;
  *) echo "usage: $0 [--browser|--consent|--private]" >&2; exit 2 ;;
esac
tmp=$(mktemp -d)
trap 'rm -f -- "$tmp/engine.test"; rmdir "$tmp"' EXIT
if [[ ${1:-} == --private ]]; then
  GOPROXY=off python3 -I -B scripts/build-private-desktop-fixture.py "$tmp/engine.test"
else
  GOPROXY=off go test -race -c -o "$tmp/engine.test" ./internal/engine
fi
exec 6<<<"tester:x:$(id -u):$(id -g):Fixture:/home/test:/usr/bin/sh"
exec 7<<<"tester:x:$(id -g):"
timeout 115s /usr/bin/bwrap --unshare-all --die-with-parent --new-session --cap-drop ALL --clearenv \
  --ro-bind /usr /usr --file 6 /etc/passwd --file 7 /etc/group \
  --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
  --proc /proc --dev /dev --size 268435456 --tmpfs /tmp \
  --dir /run --perms 0700 --dir /run/test --dir /home --perms 0700 --dir /home/test \
  --chdir /tmp --setenv HOME /home/test --setenv XDG_RUNTIME_DIR /run/test \
  --setenv PATH /usr/bin --setenv LANG C.UTF-8 --setenv CWC_CURRENT_DESKTOP_FIXTURE 1 \
  "${browser[@]}" --ro-bind "$tmp/engine.test" /engine.test -- /usr/bin/dbus-run-session -- /usr/bin/sh -s <<'SH'
set -eu
[ "$XDG_RUNTIME_DIR" = /run/test ] && ! env | grep -q '^WAYLAND_DISPLAY=' && ! env | grep -q '^DISPLAY=' || exit 1
gst-inspect-1.0 pipewiresrc >/dev/null 2>&1
pipewire > /tmp/server.log 2>&1 &
sleep .4
wireplumber > /tmp/wire.log 2>&1 &
sleep .4
gst-launch-1.0 -q videotestsrc is-live=true pattern=red ! 'video/x-raw,format=RGB,width=320,height=200,framerate=12/1' ! pipewiresink mode=provide 'stream-properties=props,node.name=cwc_mock_red,media.class=Video/Source' > /tmp/red 2>&1 &
gst-launch-1.0 -q videotestsrc is-live=true pattern=blue ! 'video/x-raw,format=RGB,width=320,height=200,framerate=12/1' ! pipewiresink mode=provide 'stream-properties=props,node.name=cwc_mock_blue,media.class=Video/Source' > /tmp/blue 2>&1 &
sleep 1.6
python3 -I -B - <<'PY'
import os, json, subprocess, time
for _ in range(25):
    nodes = json.loads(subprocess.check_output(['pw-dump']))
    sources = {e['info']['props'].get('node.name'): (e['id'], e['info']['props']['object.serial'])
               for e in nodes if e['type'].endswith('Node')}
    if all('cwc_mock_' + c in sources for c in ('red', 'blue')):
        break
    time.sleep(.2)
for color in ('red', 'blue'):
    node, serial = sources['cwc_mock_' + color]
    os.environ[color.upper() + '_ID'] = str(node)
    os.environ[color.upper() + '_SERIAL'] = str(serial)
os.execv('/engine.test', ['/engine.test','-test.run=^TestCurrentDesktop', '-test.v','-test.timeout=100s'])
PY
SH
