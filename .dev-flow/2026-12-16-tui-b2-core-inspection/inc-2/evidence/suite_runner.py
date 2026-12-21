"""inc-2 suite runner: runs touched B2 inc-2 suites in isolated scratch HOME/XDG and prints ``TESTS <n>``."""
from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

TESTS = [
    "tests/test_tui_b2_core_inspection.py",
    "tests/test_u2_inc5_static_gates_part2.py",
    "tests/test_tui_mac_coverage.py",
    "tests/test_legend_n8.py",
    "tests/test_legend_two_pane.py",
    "tests/test_tui_a2l_issue_recolor.py",
    "tests/test_validation_service_supplemental.py",
    "tests/test_tui_insight_style.py",
    "tests/test_tui_patch_json.py",
    "tests/test_import_census.py",
    "tests/test_tui_b1_shell_tokens.py",
    "tests/test_tui_directionb.py::test_at_038c_a2l_error_row_keeps_severity_style",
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
