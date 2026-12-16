"""inc-2 suite runner: runs inc-2 and layout/focus/purity regression suites in isolated scratch HOME/XDG."""
from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

TESTS = [
    "tests/test_patch_v2_workbench.py",
    "tests/test_tui_patch_card.py",
    "tests/test_b103_inc8_p_layout.py",
    "tests/test_b103_inc10_g1_panel.py",
    "tests/test_b103_inc10_g1_controls.py",
    "tests/test_tui_patch_layout.py",
    "tests/test_tui_patch_editor_b94.py",
    "tests/test_tui_patch_chips.py",
    "tests/test_batch_d_inc2_hardening.py",
    "tests/test_b97_patch_editor.py::test_r_pe_114_allow_listed_patch_ids_have_one_builder",
    "tests/test_b97_patch_editor.py::test_tc_b97_04_no_unscoped_patch_rule_in_the_whole_stylesheet",
    "tests/test_b97_chips_help.py::test_tc_b97_32_patch_help_names_every_label",
    "tests/test_b97_width.py::test_tc_b97_37_patch_no_wrapped_row_and_clips",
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
