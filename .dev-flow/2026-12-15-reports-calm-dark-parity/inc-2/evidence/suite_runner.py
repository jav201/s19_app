"""inc-2 suite runner: runs diff, before-after, check report, filter audit,
and hue/golden hygiene tests in an isolated scratch HOME/XDG environment and
prints one line ``TESTS <n>``.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

NODES = [
    "tests/test_diff_report_service.py",
    "tests/test_before_after_report.py",
    "tests/test_batch_e_inc4_check_reports.py",
    "tests/test_batch_e_inc5_ab_diff_and_reports.py",
    "tests/test_tui_patch_json.py::test_tc079_5c_hue_census_is_complete",
    "tests/test_suite_hygiene.py::test_r_tst_080_report_goldens_hold_no_tool_version",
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
        cmd = [sys.executable, "-B", "-m", "pytest", "-q", "-p", "no:cacheprovider", "-rf"] + NODES
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
    sys.stdout.write(proc.stdout[-4000:])
    sys.stdout.flush()
    if proc.returncode:
        sys.stderr.write(proc.stderr[-2000:])
        sys.stderr.flush()
        return 1
    tail = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    passed = re.search(r"(\d+) passed", tail[-1]) if tail else None
    n = int(passed.group(1)) if passed else 0
    print(f"TESTS {n}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
