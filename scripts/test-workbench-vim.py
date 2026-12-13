"""Run the browser test with Vim *only* in a disposable build of the sandbox.

The overlay adds one trusted, read-only system binary and its ELF dependencies
to the existing Linux test runner. No host paths, history, config or network
are available to Vim. The shipping runner's allowlist is unchanged.
"""
import json
import os
from pathlib import Path
import subprocess
import tempfile


root = Path(__file__).resolve().parents[1]
runner = root / "internal" / "workbenchterm" / "runner_linux.go"
source = runner.read_text(encoding="utf-8")
tools = '[]string{"bash", "cat", "ls", "mkdir", "sleep", "stty"}'
if source.count(tools) != 1:
    raise SystemExit("Unexpected isolated runner allowlist; review this fixture first.")
if not Path("/usr/bin/vim").is_file():
    raise SystemExit("This optional test requires the system /usr/bin/vim.")
with tempfile.TemporaryDirectory(prefix="cwc-vim-") as directory:
    fixture = Path(directory) / "runner_linux.go"
    fixture.write_text(source.replace(tools, tools[:-1] + ', "vim"}'), encoding="utf-8")
    overlay = Path(directory) / "overlay.json"
    overlay.write_text(json.dumps({"Replace": {str(runner): str(fixture)}}), encoding="utf-8")
    subprocess.run(
        ["go", "test", "-overlay", str(overlay), "-race", "-count=1", "-v",
         "-run", "^TestWorkbenchTerminalBrowser$", "./internal/oauthserver"],
        cwd=root, check=True,
        env=dict(os.environ, CWC_WORKBENCH_BROWSER_TEST="1", CWC_WORKBENCH_LINUX_TEST="1",
                 CWC_TEST_VIM="1"),
    )
