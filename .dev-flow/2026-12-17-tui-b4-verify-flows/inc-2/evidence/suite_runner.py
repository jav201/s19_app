"""Regression suite runner for TUI Design 0.8.0 Batch 4, increment 2."""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]

TEST_TARGETS = [
    "tests/test_tui_b4_verify_flows.py",
    "tests/test_b97_check_editor.py",
    "tests/test_tui_check_editor.py",
    "tests/test_b97_width.py::test_tc_b97_59_below_the_range_actions_reachable",
    "tests/test_b97_width.py::test_at_b97_24_breakpoint_and_below_the_range_by_key",
    "tests/test_b102_patch_picker.py",
    "tests/test_b103_inc8b_bw.py",
    "tests/test_tui_checks_screen.py",
    "tests/test_tui_patch_chips.py",
    "tests/test_tui_patch_checks_strip.py",
    "tests/test_ci_green_inc3_g1g3_paint.py",
    "tests/test_checks_engine.py",
    "tests/test_id_registry.py",
    "tests/test_import_census.py",
    "tests/test_engine_unchanged.py",
]


def main() -> int:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["DISPLAY"] = ""
    env["WAYLAND_DISPLAY"] = ""
    for k in ("NO_COLOR", "CI"):
        env.pop(k, None)
    cmd = [
        sys.executable,
        "-B",
        "-m",
        "pytest",
        "-q",
        "-n",
        "8",
        "-p",
        "no:cacheprovider",
        *TEST_TARGETS,
    ]
    proc = subprocess.run(cmd, cwd=str(REPO), env=env, capture_output=True, text=True, check=False)
    combined = proc.stdout + "\n" + proc.stderr
    sys.stdout.write(proc.stdout)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        return proc.returncode
    m = re.search(r"(\d+)\s+passed", combined)
    if not m:
        sys.stderr.write("suite_runner: could not parse passed test count\n")
        return 1
    print(f"TESTS {m.group(1)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
