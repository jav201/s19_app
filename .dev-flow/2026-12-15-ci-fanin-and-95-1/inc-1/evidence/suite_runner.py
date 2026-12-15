"""inc-1 suite runner: runs the touched workflow, hygiene, doc, and 95/1 tests in an
isolated scratch HOME/XDG environment and prints one line ``TESTS <n>``.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

LANE_2 = [
    "tests/test_b103_inc9b_w.py::test_r_pe_bench_95_1_a_decode_that_ends_inside_the_grace_never_paints_the_cue",
]

LANE_1 = [
    "tests/test_suite_hygiene.py",
    "tests/test_ci_green_shard.py",
    "tests/test_batch_d_inc3_hardening.py",
    "tests/test_b101_doc_hygiene.py",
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


def _run(extra: list[str], nodes: list[str], env: dict[str, str]) -> tuple[int, int]:
    cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-rf"] + extra + nodes
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
    sys.stdout.write(proc.stdout[-4000:])
    sys.stdout.flush()
    if proc.returncode:
        sys.stderr.write(proc.stderr[-2000:])
        sys.stderr.flush()
    tail = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    passed = re.search(r"(\d+) passed", tail[-1]) if tail else None
    return proc.returncode, int(passed.group(1)) if passed else 0


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        env = _isolated_env(Path(tmp))
        # Lane 2 first on quiet host so lane 1 parallelism cannot skew timing.
        code_2, n_2 = _run(["-m", "serial_timing"], LANE_2, env)
        code_1, n_1 = _run(["-n", "4", "-m", "not serial_timing and not slow"], LANE_1, env)
    if code_1 or code_2:
        print(f"lane 1 exit {code_1}, lane 2 exit {code_2}")
        return 1
    print(f"TESTS {n_1 + n_2}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
