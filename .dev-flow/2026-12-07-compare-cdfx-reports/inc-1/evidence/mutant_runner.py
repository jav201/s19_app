#!/usr/bin/env python3
"""Mutant battery for Inc 1 (R-CLIP-LNX.1..8) — generated evidence."""
from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
PRODUCT = Path("s19_app/tui/os_clipboard_input.py")
PY = "/home/javiergranados/miniforge3/envs/deskenv/bin/python"
OUT = REPO / ".dev-flow/2026-12-07-compare-cdfx-reports/inc-1/evidence/mutant-run.txt"
SCRATCH = Path(tempfile.gettempdir()) / "s19-inc1-mutants"
TREE = SCRATCH / "tree"

MUTANTS = [
    (
        "R-CLIP-LNX.1-headless-env-guard",
        [(
            'if not sys.platform.startswith("linux") or not os.environ.get(required_env):\n        return None',
            'if not sys.platform.startswith("linux"):\n        return None',
        )],
        "test_headless_linux_spawns_no_subprocesses",
        "tests/test_linux_clipboard.py",
    ),
    (
        "R-CLIP-LNX.2-wl-paste-no-newline",
        [(
            'return _run_linux_read("wl-paste", ("--no-newline",), "WAYLAND_DISPLAY")',
            'return _run_linux_read("wl-paste", (), "WAYLAND_DISPLAY")',
        )],
        "test_wayland_read_and_write_utf8_verbatim",
        "tests/test_linux_clipboard.py",
    ),
    (
        "R-CLIP-LNX.3-write-devnull-stdout",
        [(
            'stdout=subprocess.DEVNULL,\n                stderr=subprocess.DEVNULL,',
            'stdout=subprocess.PIPE,\n                stderr=subprocess.DEVNULL,',
        )],
        "test_wayland_read_and_write_utf8_verbatim",
        "tests/test_linux_clipboard.py",
    ),
    (
        "R-CLIP-LNX.4-drop-xsel-fallback",
        [(
            '    ("xsel", _read_via_xsel),\n)',
            ')',
        )],
        "test_xclip_failure_falls_back_to_xsel",
        "tests/test_linux_clipboard.py",
    ),
    (
        "R-CLIP-LNX.5-drop-xok-check",
        [(
            'if os.path.isfile(candidate) and os.access(candidate, os.X_OK):',
            'if os.path.isfile(candidate):',
        )],
        "test_resolve_linux_tool_ignores_untrusted_path",
        "tests/test_linux_clipboard.py",
    ),
    (
        "R-CLIP-LNX.6-log-clipboard-secret",
        [(
            'payload = text.encode("utf-8", errors="replace")',
            'logger.debug("clipboard=%s", text)\n    payload = text.encode("utf-8", errors="replace")',
        )],
        "test_linux_cap_nul_and_no_clipboard_text_logged",
        "tests/test_linux_clipboard.py",
    ),
    (
        "R-CLIP-LNX.7-drop-win32-guard",
        [(
            '    if not sys.platform.startswith("linux"):\n        return None\n    if not tool_name',
            '    if not tool_name',
        )],
        "test_windows_platform_never_invokes_linux_tools",
        "tests/test_linux_clipboard.py",
    ),
    (
        "R-CLIP-LNX.8-drop-markup-false",
        [(
            '            app.notify(\n                _copy_notice_text(original_text),\n                severity="information",\n                markup=False,\n            )',
            '            app.notify(\n                _copy_notice_text(original_text),\n                severity="information",\n            )',
        )],
        "test_textual_pilot_linux_ctrl_v_and_ctrl_c",
        "tests/test_linux_clipboard.py",
    ),
]


def main() -> int:
    text = (REPO / PRODUCT).read_text(encoding="utf-8")
    missing = []
    for name, reps, _k, _tf in MUTANTS:
        for old, _new in reps:
            if text.count(old) != 1:
                missing.append(f"{name}: count={text.count(old)} for {old[:60]!r}")
    if missing:
        print("ANCHOR-INVALID:\n" + "\n".join(missing))
        return 2
    if TREE.exists():
        shutil.rmtree(TREE)
    TREE.mkdir(parents=True)
    for d in ("s19_app", "tests"):
        shutil.copytree(REPO / d, TREE / d, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    shutil.copy2(REPO / "pyproject.toml", TREE / "pyproject.toml")

    source = TREE / PRODUCT
    pristine = source.read_text(encoding="utf-8")
    lines = [f"mutant-run inc-1: {len(MUTANTS)} negative controls", ""]
    survived = 0
    for name, reps, k, tf in MUTANTS:
        mutated = pristine
        for old, new in reps:
            mutated = mutated.replace(old, new, 1)
        source.write_text(mutated, encoding="utf-8")
        proc = subprocess.run(
            [PY, "-m", "pytest", "-p", "no:cacheprovider", "-q", tf, "-k", k],
            cwd=TREE,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )
        verdict = "KILLED" if proc.returncode != 0 else "SURVIVED"
        if verdict != "KILLED":
            survived += 1
        lines.append(f"{name}: {verdict} (exit {proc.returncode}) -k {k}")
        for tl in proc.stdout.strip().splitlines()[-2:]:
            lines.append(f"    {tl}")
        lines.append("")
    source.write_text(pristine, encoding="utf-8")
    shutil.rmtree(SCRATCH, ignore_errors=True)
    lines.append(f"Summary: {len(MUTANTS) - survived}/{len(MUTANTS)} KILLED, {survived} SURVIVED")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 1 if survived else 0


if __name__ == "__main__":
    raise SystemExit(main())
