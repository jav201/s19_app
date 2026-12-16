"""inc-2 suite runner: runs CDFX service, CDFX export, CDFX TUI modal, and A2L
definition tests in an isolated scratch HOME/XDG environment and prints one
line ``TESTS <n>``."""
from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

TESTS = [
    "tests/test_cdfx_service.py",
    "tests/test_cdfx_patch_export.py",
    "tests/test_tui_cdfx_import.py",
    "tests/test_b103_a2l_definition.py",
    "tests/test_b103_a2l_definition_arrays_write.py",
]


def _isolated_env(scratch: Path) -> dict[str, str]:
    env = dict(os.environ)
    for key in ("NO_COLOR", "S19_TEST_SHARD", "CI"):
        env.pop(key, None)
    env["HOME"] = str(scratch)
    for sub, var in (
        ("st", "XDG_STATE_HOME"),
        ("cf", "XDG_CONFIG_HOME"),
        ("dt", "XDG_DATA_HOME"),
        ("ca", "XDG_CACHE_HOME"),
    ):
        d = scratch / sub
        d.mkdir(parents=True, exist_ok=True)
        env[var] = str(d)
    env["DISPLAY"] = ""
    env["WAYLAND_DISPLAY"] = ""
    env["PYTHONPATH"] = os.getcwd()
    return env


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        env = _isolated_env(Path(tmp))
        cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-n", "4", "-rf"] + TESTS
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
    sys.stdout.write(proc.stdout[-4000:])
    sys.stdout.flush()
    if proc.returncode:
        sys.stderr.write(proc.stderr[-2000:])
        sys.stderr.flush()
        return proc.returncode
    tail = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    passed = re.search(r"(\d+) passed", tail[-1]) if tail else None
    print(f"TESTS {int(passed.group(1)) if passed else 0}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
