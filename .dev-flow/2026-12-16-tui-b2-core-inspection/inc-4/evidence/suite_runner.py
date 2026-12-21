"""inc-4 suite runner: runs touched B2 inc-4 suites in isolated scratch HOME/XDG and prints ``TESTS <n>``."""
from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

TESTS = [
    "tests/test_tui_b2_core_inspection.py",
    "tests/test_tui_workspace_layout.py",
    "tests/test_tui_workspace_insight.py",
    "tests/test_tui_mac_layout.py",
    "tests/test_b101_hex_jump.py",
    "tests/test_b101_inplace_views.py",
    "tests/test_b100_focus.py",
    "tests/test_b103_copy_views.py",
    "tests/test_u1_inc1_shell_chrome.py",
    "tests/test_u1_inc2_focus_chrome.py",
    "tests/test_tui_b1_shell_tokens.py",
    "tests/test_render_hexview.py",
    "tests/test_id_registry.py",
    "tests/test_no_private_tokens.py",
    "tests/test_engine_unchanged.py",
]


def _isolated_env(scratch: Path) -> dict[str, str]:
    env = dict(os.environ)
    for key in ("NO_COLOR", "S19_TEST_SHARD", "CI"):
        env.pop(key, None)
    env["HOME"] = str(scratch)
    env["XDG_STATE_HOME"] = str(scratch / "st")
    env["XDG_CONFIG_HOME"] = str(scratch / "cf")
    env["XDG_DATA_HOME"] = str(scratch / "dt")
    env["XDG_CACHE_HOME"] = str(scratch / "ca")
    env["DISPLAY"] = ""
    env["WAYLAND_DISPLAY"] = ""
    env["PYTHONPATH"] = os.getcwd()
    for sub in ("st", "cf", "dt", "ca"):
        (scratch / sub).mkdir(parents=True, exist_ok=True)
    return env


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        env = _isolated_env(Path(tmp))
        cmd = [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "-n",
            "4",
            "-p",
            "no:cacheprovider",
            "-rf",
        ] + TESTS
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
    sys.stdout.write(proc.stdout[-4000:])
    sys.stdout.flush()
    if proc.returncode:
        sys.stderr.write(proc.stderr[-2000:])
        sys.stderr.flush()
        return 1
    tail = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    passed = re.search(r"(\d+) passed", tail[-1]) if tail else None
    if not passed:
        return 1
    print(f"TESTS {int(passed.group(1))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
