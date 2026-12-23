"""inc-2 suite runner: runs touched B3 inc-2 suites in isolated scratch HOME/XDG and prints ``TESTS <n>``."""
from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

TESTS = [
    "tests/test_tui_b3_compare_reports.py",
    "tests/test_tui_diff_screen.py",
    "tests/test_tui_full_cal_compare.py",
    "tests/test_full_cal_closeout_handoffs.py",
    "tests/test_diff_same_path_guard.py",
    "tests/test_tui_diff_compare_realpath.py",
    "tests/test_report_off_ui_thread.py",
    "tests/test_batch_e_inc5_ab_diff_and_reports.py",
    "tests/test_b100_busy.py",
    "tests/test_tui_report_filter_surface.py",
    "tests/test_tui_patch_big.py",
    "tests/test_u2_inc1_layout_contrast_map.py",
    "tests/test_tui_b1_shell_tokens.py",
    "tests/test_id_registry.py",
    "tests/test_import_census.py",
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
            "8",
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
