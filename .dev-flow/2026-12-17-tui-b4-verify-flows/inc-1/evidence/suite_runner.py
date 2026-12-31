"""Regression suite runner for TUI Design 0.8.0 Batch 4, increment 1."""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]

TEST_TARGETS = [
    "tests/test_tui_b4_verify_flows.py",
    "tests/test_segment_split_window.py",
    "tests/test_tui_patch_json.py::test_tc079_5_magenta_hue_distance",
    "tests/test_tui_patch_json.py::test_tc079_5c_hue_census_is_complete",
    "tests/test_b101_inplace_views.py::test_r_seg_prev_22_1_preview_refresh_keeps_the_focus",
    "tests/test_b101_unload_focus.py",
    "tests/test_tui_b1_shell_tokens.py",
    "tests/test_id_registry.py",
    "tests/test_import_census.py",
    "tests/test_engine_unchanged.py",
    # Note: tests/test_no_private_tokens.py runs standalone at Batch 4 END (matching inc-2..inc-6).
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
