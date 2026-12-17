"""inc-4 suite runner: runs Flow, Fused Flow, Chain-Set, A2B, static gates,
binary-write law, staging allowlist, hue census, and import census tests in an
isolated scratch HOME/XDG environment and prints ``TESTS <n>``.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

NODES = [
    "tests/test_flow_report_service.py",
    "tests/test_flow_report_composer_f2.py",
    "tests/test_flow_report_fusion.py",
    "tests/test_flow_report_ac6_golden.py",
    "tests/test_flow_chainset_b94.py",
    "tests/test_flow_a2b_b94.py",
    "tests/test_u2_inc6_static_gates_zero.py",
    "tests/test_report_document_bytes.py",
    "tests/test_b99_staging.py",
    "tests/test_tui_flow_execution_report_f2.py",
    "tests/test_tui_patch_json.py::test_tc079_5c_hue_census_is_complete",
    "tests/test_import_census.py",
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
        cmd = [
            sys.executable,
            "-B",
            "-m",
            "pytest",
            "-q",
            "-n",
            "auto",
            "-p",
            "no:cacheprovider",
            "-rf",
        ] + NODES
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
