"""Regression suite runner for TUI Design 0.8.0 Batch 4, increment 6."""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]

TEST_TARGETS = [
    "tests/test_tui_b4_verify_flows.py",
    "tests/test_b97_flow_execution.py",
    "tests/test_b97_chips_help.py",
    "tests/test_b101_flow_shown_widgets.py",
    "tests/test_b97_flow_builder.py",
    "tests/test_flow_builder_render.py",
    "tests/test_flow_crc_ui.py",
    "tests/test_flow_report_ui.py",
    "tests/test_flow_multi_image_ui.py",
    "tests/test_tui_flow_builder_b94.py",
    "tests/test_tui_flow_execution_b94.py",
    "tests/test_flow_external_step_b96.py",
    "tests/test_tui_flow_report_block_f2.py",
    "tests/test_tui_flow_execution_report_f2.py",
    "tests/test_batch_c_focus_and_css.py",
    "tests/test_b101_flow_names_ui.py",
    "tests/test_b97_width.py::test_tc_b97_35_execution_no_horizontal_overflow",
    "tests/test_b97_width.py::test_tc_b97_59_execution_below_the_range_actions_reachable",
    "tests/test_tui_directionb.py::test_at_flow_add_blocks_and_run_renders_result",
    "tests/test_id_registry.py",
    "tests/test_import_census.py",
    "tests/test_engine_unchanged.py",
]


def main() -> int:
    short_tmp = Path.home() / ".cache" / "s19t"
    short_tmp.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["TMPDIR"] = str(short_tmp)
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
