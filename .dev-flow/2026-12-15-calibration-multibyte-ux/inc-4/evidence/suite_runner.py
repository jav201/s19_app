"""inc-4 suite runner: runs inc-4 bench UX, 2D paste, shipped bench key/tool, clipboard/import census, and stylesheet regressions in isolated scratch HOME/XDG."""
from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

TESTS = [
    "tests/test_patch_four_base.py",
    "tests/test_patch_v2_workbench.py",
    "tests/test_b103_inc9_w_keys.py",
    "tests/test_b103_inc9_b_tools.py",
    "tests/test_b103_inc9_w_stage.py",
    "tests/test_b103_clipboard_core.py::test_r_tui_044_1_18_every_single_line_box_is_os_clipboard_input",
    "tests/test_b103_clipboard_core.py::test_r_paste_18_8_every_multi_line_box_is_capped_text_area",
    "tests/test_b103_clipboard_core.py::test_r_paste_19_1_and_33_1_every_text_box_is_the_two_classes",
    "tests/test_import_census.py::test_tc653_safe_text_import_census",
    "tests/test_batch_d_inc2_hardening.py",
    "tests/test_b97_patch_editor.py::test_tc_b97_04_no_unscoped_patch_rule_in_the_whole_stylesheet",
    "tests/test_b97_chips_help.py::test_tc_b97_32_patch_help_names_every_label",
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
        cmd = [sys.executable, "-m", "pytest", "-q", "-n", "8", "-p", "no:cacheprovider", "-rf"] + TESTS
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
